"""v1.3.0 current-stage tests: import-aware ach_core carrier, adapter/GSE writer edge cases,
runtime-safe uplay_ids, multi-process launcher tracking, and the AW Next coexistence guard.
"""

from __future__ import annotations

import json
import re
import threading
from pathlib import Path
from typing import Any, Dict, List

import pytest

from adapters.ach_core_events import AchCoreEventsAdapter
from adapters.mini_uplay_r1 import MiniUplayR1Adapter
from core.config import RegisteredGameProfile
from core.detector import AW_NEXT_BACKUP_DIR_NAME, detect_aw_next_uplay_fix
from core.game_ids import game_steam_appid, game_uplay_ids, normalize_uplay_ids, sanitize_game_entry
from core.gse_writer import GSESavesWriter, _get_path_lock
from core.pe_detector import analyze_ach_core_carrier_imports, inspect_game_folder
from core.proxy_deployer import (
    deploy_ach_core,
    deploy_capture_engine,
    resolve_quick_play_plan,
    select_ach_core_carrier,
)
from core.tray_service import TrayAutoWatchService
from core.watch_runtime import ProcessGroupTracker, expand_exe_group
from tests.test_ach_core_integration import _make_ach_core_dll, _make_third_party_dll, _sample_game
from tests.test_pe_detector import _build_synthetic_pe

PROJECT_ROOT = Path(__file__).resolve().parents[1]


# --- helpers ---------------------------------------------------------------------------------


def _exe(static: Dict[str, List[str]], *, arch: str = "x64", delay: Dict[str, List[str]] | None = None) -> bytes:
    return _build_synthetic_pe(arch=arch, is_dll=False, static_imports=static, delay_imports=delay)


def _dll(static: Dict[str, List[str]], *, arch: str = "x64") -> bytes:
    return _build_synthetic_pe(arch=arch, is_dll=True, static_imports=static, exports=["EngineMain"])


def _watch_dogs_layout(root: Path) -> Path:
    """watch_dogs.exe -> Disrupt_b64.dll -> DINPUT8.dll + uplay_r1_loader64.dll (real-world preflight)."""
    bin_dir = root / "bin"
    bin_dir.mkdir(parents=True)
    (bin_dir / "watch_dogs.exe").write_bytes(
        _exe({"KERNEL32.dll": ["ExitProcess"], "Disrupt_b64.dll": ["EngineMain"], "MSVCR100.dll": ["malloc"]})
    )
    (bin_dir / "Disrupt_b64.dll").write_bytes(
        _dll(
            {
                "KERNEL32.dll": ["LoadLibraryW"],
                "DINPUT8.dll": ["DirectInput8Create"],
                "uplay_r1_loader64.dll": ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement"],
            }
        )
    )
    return bin_dir


# --- 1. import-aware ach_core carrier ---------------------------------------------------------


def test_carrier_analysis_follows_engine_dll_to_dinput8(tmp_path: Path) -> None:
    bin_dir = _watch_dogs_layout(tmp_path)
    res = analyze_ach_core_carrier_imports(bin_dir / "watch_dogs.exe")
    assert res.ok
    assert res.imported_carriers == ("dinput8.dll",)
    assert res.importers["dinput8.dll"] == ("Disrupt_b64.dll",)
    assert "Disrupt_b64.dll" in res.scanned_local_dlls
    assert "dinput8.dll <- Disrupt_b64.dll" in res.reason


def test_auto_carrier_picks_imported_dinput8_over_free_version_slot(tmp_path: Path) -> None:
    bin_dir = _watch_dogs_layout(tmp_path)
    logs: List[str] = []
    label, path, already, conflicts = select_ach_core_carrier(
        bin_dir, "auto", main_exe=bin_dir / "watch_dogs.exe", on_log=logs.append
    )
    assert label == "dinput8.dll" and path == bin_dir / "dinput8.dll"
    assert already is False and conflicts == []
    assert any("Disrupt_b64.dll" in m for m in logs)
    assert any("Selected 'dinput8.dll'" in m for m in logs)

    # Legacy callers without main_exe keep the fixed version.dll-first order.
    assert select_ach_core_carrier(bin_dir, "auto")[0] == "version.dll"
    # An explicit user choice is never overridden by the import analysis.
    assert select_ach_core_carrier(bin_dir, "version.dll", main_exe=bin_dir / "watch_dogs.exe")[0] == "version.dll"


def test_auto_carrier_delay_import_and_arch_mismatch(tmp_path: Path) -> None:
    game = tmp_path / "g1"
    game.mkdir()
    (game / "game.exe").write_bytes(
        _exe({"KERNEL32.dll": ["ExitProcess"]}, delay={"VERSION.dll": ["GetFileVersionInfoW"]})
    )
    res = analyze_ach_core_carrier_imports(game / "game.exe")
    assert res.imported_carriers == ("version.dll",)
    assert res.importers["version.dll"] == ("game.exe (delay)",)

    # A neighbouring DLL of the wrong architecture is not loaded by the game, so it is ignored.
    game2 = tmp_path / "g2"
    game2.mkdir()
    (game2 / "game.exe").write_bytes(_exe({"engine.dll": ["EngineMain"]}))
    (game2 / "engine.dll").write_bytes(_dll({"DINPUT8.dll": ["DirectInput8Create"]}, arch="x86"))
    res2 = analyze_ach_core_carrier_imports(game2 / "game.exe")
    assert res2.imported_carriers == ()
    assert res2.scanned_local_dlls == ()


def test_auto_carrier_no_imports_keeps_default_order_and_logs(tmp_path: Path) -> None:
    game = tmp_path / "plain"
    game.mkdir()
    (game / "game.exe").write_bytes(_exe({"KERNEL32.dll": ["ExitProcess"]}))
    logs: List[str] = []
    label, *_ = select_ach_core_carrier(game, "auto", main_exe=game / "game.exe", on_log=logs.append)
    assert label == "version.dll"
    assert any("Using default order" in m for m in logs)


def test_auto_carrier_conflict_prefers_asi_then_warns_on_unimported(tmp_path: Path) -> None:
    bin_dir = _watch_dogs_layout(tmp_path)
    third = _make_third_party_dll("x64", marker="ReShadeInit")
    (bin_dir / "dinput8.dll").write_bytes(third)

    # dinput8 (the only imported carrier) is third-party; an ASI loader folder wins next.
    (bin_dir / "scripts").mkdir()
    label, _p, _a, conflicts = select_ach_core_carrier(bin_dir, "auto", main_exe=bin_dir / "watch_dogs.exe")
    assert label == "scripts/ach_core.asi"
    assert any("dinput8.dll" in c for c in conflicts)

    # Without an ASI folder the non-imported version.dll is a last resort, with a clear warning.
    (bin_dir / "scripts").rmdir()
    logs: List[str] = []
    label2, *_ = select_ach_core_carrier(
        bin_dir, "auto", main_exe=bin_dir / "watch_dogs.exe", on_log=logs.append
    )
    assert label2 == "version.dll"
    assert any("WARNING: 'version.dll' is not imported" in m for m in logs)
    assert (bin_dir / "dinput8.dll").read_bytes() == third


def test_deploy_ach_core_watch_dogs_layout_uses_dinput8(tmp_path: Path) -> None:
    bin_dir = _watch_dogs_layout(tmp_path / "Watch Dogs")
    proxy_dir = tmp_path / "proxy_rt"
    proxy_dir.mkdir()
    (proxy_dir / "ach_core64.dll").write_bytes(_make_ach_core_dll("x64"))
    logs: List[str] = []
    rep = deploy_ach_core(
        _sample_game(),
        bin_dir,
        proxy_runtime_dir=proxy_dir,
        backup_root=tmp_path / "bk",
        manifest_path=tmp_path / "bk" / "manifest.json",
        on_log=logs.append,
    )
    assert rep.ok, rep.errors
    assert rep.carrier == "dinput8.dll"
    assert (bin_dir / "dinput8.dll").is_file()
    assert not (bin_dir / "version.dll").exists()

    plan = resolve_quick_play_plan(inspect_game_folder(bin_dir), proxy_runtime_dir=proxy_dir, capture_engine="auto")
    assert plan.action == "launch_ach_core" and plan.ach_core_carrier == "dinput8.dll"


# --- 2. adapters + GSE writer stability -------------------------------------------------------


class _FlakyWriter(GSESavesWriter):
    """Raises OSError on the first `fail_times` record_unlock calls (simulated AV/file lock)."""

    def __init__(self, root: Path, fail_times: int = 1) -> None:
        super().__init__(gse_saves_root=root)
        self.fail_times = fail_times

    def record_unlock(self, *args: Any, **kwargs: Any):  # type: ignore[override]
        if self.fail_times > 0:
            self.fail_times -= 1
            raise PermissionError(32, "The process cannot access the file")
        return super().record_unlock(*args, **kwargs)


def _r1_game() -> Dict[str, Any]:
    return {
        "slug": "far_cry_3",
        "name": "Far Cry 3",
        "steam_appid": "220240",
        "uplay_ids": ["46"],
        "key_prefix": "FC3_ACH_",
        "zero_pad": 0,
        "achievements": {"1": {"api": "FC3_FIRST", "name": "First", "desc": "d"}},
    }


def test_r1_json_failed_write_is_retried_not_lost(tmp_path: Path) -> None:
    saves = tmp_path / "R1 UplayEmu Saves"
    (saves / "46").mkdir(parents=True)
    (saves / "46" / "achievements.json").write_text(
        json.dumps({"1": {"earned": True, "earned_time": 1700000000}}), encoding="utf-8"
    )
    logs: List[str] = []
    adapter = MiniUplayR1Adapter(saves_root=saves, on_log=logs.append)
    writer = _FlakyWriter(tmp_path / "GSE", fail_times=1)

    assert adapter.poll_once(_r1_game(), writer) == []
    assert any("will retry" in m for m in logs)
    res = adapter.poll_once(_r1_game(), writer)
    assert [r.status for r in res] == ["written"]
    assert writer.read_achievements("220240")["FC3_FIRST"]["earned"] is True


def test_r1_log_partial_line_and_failed_write_retry(tmp_path: Path) -> None:
    game_dir = tmp_path / "game"
    game_dir.mkdir()
    log = game_dir / "upc_r1.log"
    adapter = MiniUplayR1Adapter(saves_root=tmp_path / "none")
    writer = _FlakyWriter(tmp_path / "GSE", fail_times=1)

    # The game is mid-write: no trailing newline and the size is still changing.
    log.write_bytes(b"UPLAY_ACH_EarnAchievement => achievementId (")
    assert adapter.poll_once(_r1_game(), writer, game_dir=game_dir) == []
    log.write_bytes(b"UPLAY_ACH_EarnAchievement => achievementId (1)")
    assert adapter.poll_once(_r1_game(), writer, game_dir=game_dir) == []  # size changed -> wait
    # Size stable now -> consumed; first write fails (flaky), then the retry succeeds.
    assert adapter.poll_once(_r1_game(), writer, game_dir=game_dir) == []
    res = adapter.poll_once(_r1_game(), writer, game_dir=game_dir)
    assert [r.api_key for r in res] == ["FC3_FIRST"]
    assert adapter.poll_once(_r1_game(), writer, game_dir=game_dir) == []  # no duplicate


def test_adapters_skip_missing_appid_and_bad_uplay_ids_without_raising(tmp_path: Path) -> None:
    saves = tmp_path / "R1 UplayEmu Saves"
    (saves / "46").mkdir(parents=True)
    (saves / "46" / "achievements.json").write_text(json.dumps({"1": {"earned": True}}), encoding="utf-8")
    logs: List[str] = []
    adapter = MiniUplayR1Adapter(saves_root=saves, on_log=logs.append)
    writer = GSESavesWriter(gse_saves_root=tmp_path / "GSE")

    no_appid = dict(_r1_game(), steam_appid="")
    assert adapter.poll_once(no_appid, writer) == []
    assert adapter.poll_once(no_appid, writer) == []
    assert sum("no valid steam_appid" in m for m in logs) == 1  # warned once, not every poll

    # A comma string must not be iterated character by character ("4", "6").
    as_string = dict(_r1_game(), uplay_ids="46")
    assert [r.api_key for r in adapter.sync_existing(as_string, writer)] == ["FC3_FIRST"]
    # Path traversal in an id is rejected.
    traversal = dict(_r1_game(), uplay_ids=["..\\..\\46"])
    assert adapter.sync_existing(traversal, writer) == []


def test_corrupt_goldberg_mirror_never_aborts_primary_write(tmp_path: Path) -> None:
    writer = GSESavesWriter(
        gse_saves_root=tmp_path / "GSE", mirror_goldberg_steam=True, goldberg_steam_root=tmp_path / "GB"
    )
    mirror = writer.mirror_path_for("220240")
    mirror.parent.mkdir(parents=True)
    mirror.write_text("{ truncated", encoding="utf-8")

    res = writer.record_unlock("220240", "FC3_FIRST", earned_time=1700000000)
    assert res.status == "written"
    assert res.mirrored_path is None
    assert writer.read_achievements("220240")["FC3_FIRST"]["earned_time"] == 1700000000
    assert mirror.read_text(encoding="utf-8") == "{ truncated"  # corrupt mirror is preserved


def test_gse_lock_is_shared_across_writers_and_path_spellings(tmp_path: Path) -> None:
    w1 = GSESavesWriter(gse_saves_root=tmp_path / "GSE")
    w2 = GSESavesWriter(gse_saves_root=tmp_path / "GSE" / "." / "")
    assert _get_path_lock(w1.target_path_for("1")) is _get_path_lock(w2.target_path_for("1"))

    errors: List[BaseException] = []

    def _worker(w: GSESavesWriter, start: int) -> None:
        try:
            for i in range(start, start + 40):
                w.record_unlock("1", f"ACH_{i}", earned_time=1700000000 + i)
        except BaseException as exc:  # pragma: no cover - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(w, n * 40)) for n, w in enumerate((w1, w2, w1, w2))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert len(w1.read_achievements("1")) == 160  # no lost updates between writers


def test_ach_core_failed_write_is_queued_and_retried(tmp_path: Path) -> None:
    events = tmp_path / "ach_core_events.jsonl"
    events.write_text(
        json.dumps(
            {"event": "achievement_unlock", "raw_id": 1, "steam_appid": "220240", "generation": "R1",
             "source_fn": "UPLAY_ACH_EarnAchievement", "timestamp": 1700000000}
        ) + "\n",
        encoding="utf-8",
    )
    adapter = AchCoreEventsAdapter(events_path=events)
    writer = _FlakyWriter(tmp_path / "GSE", fail_times=1)
    game = _sample_game()

    assert adapter.poll_once(game, writer) == []
    res = adapter.poll_once(game, writer)
    assert [r.status for r in res] == ["written"]
    assert adapter.poll_once(game, writer) == []


# --- 3. uplay_id audit + runtime safety -------------------------------------------------------


def test_normalize_uplay_ids_shapes() -> None:
    assert normalize_uplay_ids(["273", 437, " 273 "]) == ["273", "437"]
    assert normalize_uplay_ids("273, 437;5266") == ["273", "437", "5266"]
    assert normalize_uplay_ids(46) == ["46"]
    assert normalize_uplay_ids(None) == []
    assert normalize_uplay_ids(True) == []
    assert normalize_uplay_ids(["0", "-5", "abc", "..\\46", {"x": 1}]) == []
    assert game_uplay_ids({"uplay_id": "720"}) == ["720"]
    assert game_uplay_ids({"uplay_ids": ["720"], "uplay_id": "857"}) == ["720", "857"]
    assert game_steam_appid({"steam_appid": 242050}) == "242050"
    assert game_steam_appid({"steam_appid": "24/2050"}) == ""

    fixed, warnings = sanitize_game_entry({"slug": "x", "uplay_ids": "273,437", "steam_appid": "1"})
    assert fixed["uplay_ids"] == ["273", "437"] and len(warnings) == 1
    fixed2, warnings2 = sanitize_game_entry({"slug": "y", "steam_appid": "1"})
    assert "uplay_ids" not in fixed2 and "no valid uplay_ids" in warnings2[0]


def test_games_db_schema_every_game_has_valid_ids() -> None:
    db = json.loads((PROJECT_ROOT / "games_db.json").read_text(encoding="utf-8-sig"))
    games = db["games"]
    assert len(games) >= 27
    slugs = [g["slug"] for g in games]
    assert len(slugs) == len(set(slugs)), "duplicate slugs"
    digits = re.compile(r"^[1-9][0-9]*$")
    for g in games:
        assert isinstance(g["uplay_ids"], list) and g["uplay_ids"], g["slug"]
        assert all(isinstance(u, str) and digits.match(u) for u in g["uplay_ids"]), g["slug"]
        assert len(set(g["uplay_ids"])) == len(g["uplay_ids"]), g["slug"]
        assert game_uplay_ids(g) == g["uplay_ids"], g["slug"]
        assert digits.match(str(g["steam_appid"])), g["slug"]
        assert g["generation"] in ("R1", "R2"), g["slug"]
        assert sanitize_game_entry(g)[1] == [], g["slug"]


def test_load_games_db_normalizes_in_memory_only(tmp_path: Path) -> None:
    import main as app_main

    db_file = tmp_path / "games_db.json"
    raw = {"games": [{"slug": "x", "name": "X", "uplay_ids": "273, 437", "steam_appid": "1"}, "junk"]}
    db_file.write_text(json.dumps(raw), encoding="utf-8")
    loaded = app_main.load_games_db(db_file, fallback_candidates=())
    assert loaded["games"] == [{"slug": "x", "name": "X", "uplay_ids": ["273", "437"], "steam_appid": "1"}]
    assert json.loads(db_file.read_text(encoding="utf-8")) == raw
    assert app_main.first_uplay_id_for_game({"uplay_ids": "  , 720"}) == "720"


# --- 4. multi-process launcher watcher --------------------------------------------------------


class _Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def test_process_group_tracker_grace_restart_and_handoff() -> None:
    clock = _Clock()
    tr = ProcessGroupTracker(exit_grace_seconds=10.0, clock=clock)
    groups = {"fc_primal": expand_exe_group(["FCSplash.exe"])}
    assert groups["fc_primal"] == {"fcsplash.exe", "fcprimal.exe"}

    assert tr.update(groups, {"FCSplash.exe"}).launched == ("fc_primal",)
    # Splash exits, short gap, then the real game appears: no exit, no second launch.
    clock.t += 2
    upd = tr.update(groups, set())
    assert upd.launched == () and upd.exited == ()
    clock.t += 2
    upd = tr.update(groups, {"fcprimal.exe"})
    assert upd.launched == () and upd.exited == ()
    assert any("came back" in n for n in upd.notes)
    assert tr.running_exes("fc_primal") == ("fcprimal.exe",)

    # Quick restart within the grace window keeps the watcher alive.
    clock.t += 1
    tr.update(groups, set())
    clock.t += 9.5
    assert tr.update(groups, {"fcprimal.exe"}).exited == ()

    # Gone for longer than the grace window -> exactly one exit.
    tr.update(groups, set())
    clock.t += 10
    assert tr.update(groups, set()).exited == ("fc_primal",)
    assert tr.update(groups, set()).exited == ()
    assert tr.update(groups, {"fcprimal.exe"}).launched == ("fc_primal",)

    # Unregistering an active game exits it immediately.
    assert tr.update({}, {"fcprimal.exe"}).exited == ("fc_primal",)


def test_tray_service_uses_extra_exe_names_and_grace() -> None:
    clock = _Clock()
    running: set = set()
    launched: List[str] = []
    exited: List[str] = []
    profile = RegisteredGameProfile.from_dict(
        {
            "game_key": "ac_unity",
            "exe_name": "ACU.exe",
            "game_dir": "D:/Games/ACU",
            "adapter_name": "ach_core Universal Hook (JSONL)",
            "extra_exe_names": ["ACULauncher.exe", "bad/path.exe", "notes.txt", 5],
        }
    )
    assert profile.extra_exe_names == ["ACULauncher.exe"]
    assert profile.all_exe_names() == ["ACU.exe", "ACULauncher.exe"]

    svc = TrayAutoWatchService(
        get_registered_games=lambda: [profile],
        on_game_launched=lambda p: launched.append(p.game_key),
        on_game_exited=lambda p: exited.append(p.game_key),
        poll_interval=60.0,
        process_lister=lambda: set(running),
        enable_tray_icon=False,
        exit_grace_seconds=10.0,
        clock=clock,
    )
    svc.set_enabled(True)
    try:
        running.add("aculauncher.exe")
        svc.poll_once()
        running.clear()
        running.add("acu.exe")
        clock.t += 3
        svc.poll_once()
        running.clear()
        clock.t += 3
        svc.poll_once()
        running.add("acu.exe")
        clock.t += 3
        svc.poll_once()
        assert launched == ["ac_unity"] and exited == []
        running.clear()
        svc.poll_once()
        clock.t += 11
        svc.poll_once()
        assert exited == ["ac_unity"]
    finally:
        svc.set_enabled(False)


# --- 5. AW Next coexistence guard -------------------------------------------------------------


def test_detect_aw_next_uplay_fix(tmp_path: Path) -> None:
    clean = tmp_path / "clean"
    clean.mkdir()
    assert detect_aw_next_uplay_fix(clean).detected is False

    game = tmp_path / "ACU"
    game.mkdir()
    bk = game / AW_NEXT_BACKUP_DIR_NAME
    bk.mkdir()
    (bk / "uplay_r1_loader64.dll").write_bytes(b"ORIGINAL-UBI-LOADER")
    (bk / "readme.txt").write_text("x", encoding="utf-8")
    (game / "uplay_r1_loader64.dll").write_bytes(b"AW-GOLDBERG-LOADER")
    rep = detect_aw_next_uplay_fix(game)
    assert rep.detected
    assert rep.replaced_loaders == ("uplay_r1_loader64.dll",)
    assert set(rep.backed_up_files) == {"uplay_r1_loader64.dll", "readme.txt"}
    assert "Pick one" in rep.message
    # Read-only: nothing was touched.
    assert (game / "uplay_r1_loader64.dll").read_bytes() == b"AW-GOLDBERG-LOADER"


def test_aw_next_warning_in_deploy_and_quick_play(tmp_path: Path) -> None:
    game_dir = tmp_path / "FC3"
    game_dir.mkdir()
    (game_dir / "farcry3_d3d11.exe").write_bytes(
        _exe({"KERNEL32.dll": ["ExitProcess"], "VERSION.dll": ["GetFileVersionInfoSizeW"],
              "uplay_r1_loader64.dll": ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement"]})
    )
    (game_dir / AW_NEXT_BACKUP_DIR_NAME).mkdir()
    proxy_dir = tmp_path / "proxy_rt"
    proxy_dir.mkdir()
    (proxy_dir / "ach_core64.dll").write_bytes(_make_ach_core_dll("x64"))

    plan = resolve_quick_play_plan(inspect_game_folder(game_dir), proxy_runtime_dir=proxy_dir, capture_engine="auto")
    assert plan.action == "setup_ach_core"
    assert plan.aw_next_warning and "AW Next" in plan.status_line
    assert plan.badge_tone == "amber"

    logs: List[str] = []
    rep = deploy_capture_engine(
        _sample_game(),
        game_dir,
        proxy_runtime_dir=proxy_dir,
        backup_root=tmp_path / "bk",
        manifest_path=tmp_path / "bk" / "manifest.json",
        on_log=logs.append,
    )
    assert rep.ok  # warn, never block
    assert any("Achievement Watcher Next" in w for w in rep.warnings)
    assert any(m.startswith("[AW Next Guard]") for m in logs)


@pytest.mark.parametrize("name", ["version.dll", "dinput8.dll"])
def test_explicit_carrier_choice_unchanged(tmp_path: Path, name: str) -> None:
    bin_dir = _watch_dogs_layout(tmp_path)
    assert select_ach_core_carrier(bin_dir, name, main_exe=bin_dir / "watch_dogs.exe")[0] == name
