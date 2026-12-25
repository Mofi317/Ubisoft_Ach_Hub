"""Regression tests for the bugs that the v1.3.0 review reproduced in setup, rollback and the live watchers."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List
from unittest import mock

import pytest

import adapters.lumaplay as lumaplay
import core.atomic_io as atomic_io
import core.file_deployer as file_deployer
import core.proxy_deployer as pd
import main as app_main
from adapters.ach_core_events import AchCoreEventsAdapter
from core.config import ConfigManager, RegisteredGameProfile
from core.gse_writer import GSESavesWriter
from core.schema_fetcher import FetchedSchema
from core.watch_runtime import KNOWN_LAUNCHER_CHAINS
from tests.test_lumaplay_integration import _populate_clean_runtime
from tests.test_pe_detector import _build_synthetic_pe
from tests.test_persistent_rollback import _make_ali213_dll, _make_game_exe, _make_orig_loader_dll

GAME: Dict[str, Any] = {
    "slug": "vgame", "name": "V Game", "exe": "Game.exe", "steam_appid": "4242", "uplay_ids": ["77"],
    "key_prefix": "ACH_", "achievements": {"1": {"api": "ACH_1"}, "2": {"api": "ACH_2"}},
}
LOADER = "uplay_r1_loader64.dll"
LUMA_EXE = {"arch": "x86", "static_imports": {
    "KERNEL32.dll": ["ExitProcess"], "VERSION.dll": ["GetFileVersionInfoA"],
    "uplay_r1_loader.dll": ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Release"]}}
GUI = app_main.UbisoftAchHubGUI


def _files(folder: Path) -> Dict[str, str]:
    return {str(p.relative_to(folder)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in folder.rglob("*") if p.is_file()}


class _Var:
    def __init__(self, value: Any = "") -> None:
        self.value = value

    def get(self) -> Any:
        return self.value

    def set(self, value: Any) -> None:
        self.value = value


class Hub:
    """The real setup and rollback handlers without a window. `restart()` forgets the session, like a new start."""

    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp
        self.game = tmp / "game"
        self.game.mkdir()
        self.answer = True
        self.questions: List[str] = []
        self.infos: List[str] = []
        self.errors: List[str] = []
        self.launched: List[str] = []
        self.runtime: Any = None
        self.engine = "auto"
        self.profile = GAME
        self.app: Any = None
        self.restart()

    def restart(self) -> None:
        app = object.__new__(GUI)
        app.game_dir_var, app.dry_run_var = _Var(str(self.game)), _Var(False)
        app.ach_core_carrier_var, app.capture_engine_var = _Var("auto"), _Var(self.engine)
        app.mirror_goldberg_var, app.gse_root_var = _Var(False), _Var(str(self.tmp / "gse"))
        app.selected_adapter_var = _Var("")
        app.mappings_dir = self.tmp / "mappings"
        app._last_proxy_deploy = app._last_lumaplay_deploy = None
        app._watch_thread = None
        app.runtime_paths = self.runtime
        app.games = [self.profile]
        app._current_game = lambda: self.profile
        app._log_threadsafe = lambda _msg: None
        for name in ("_refresh_quick_play_status", "_sync_existing", "_start_watcher", "_restart_watcher",
                     "_start_launch_session", "_start_proxy_launch_monitor"):
            setattr(app, name, mock.Mock())
        app._launch_executable = lambda exe, _cwd: self.launched.append(Path(exe).name)
        self.app = app

    def _ask(self, title: str = "", text: str = "", **_kw: Any) -> bool:
        self.questions.append(f"{title}: {text}")
        return self.answer

    def _click(self, handler: Callable[[], Any]) -> None:
        box = SimpleNamespace(
            askyesno=self._ask,
            showinfo=lambda _t="", text="", **_k: self.infos.append(text),
            showwarning=lambda _t="", text="", **_k: self.errors.append(text),
            showerror=lambda _t="", text="", **_k: self.errors.append(text),
        )
        with mock.patch.object(app_main, "messagebox", box):
            handler()

    def ach_core(self) -> None:
        self._click(self.app._one_click_setup_ach_core)

    def light_proxy(self) -> None:
        self._click(self.app._one_click_setup_r1_proxy)

    def luma(self) -> None:
        self._click(self.app._one_click_setup_lumaplay)

    def quick_play(self) -> None:
        self._click(self.app._quick_setup_and_play)

    def rollback(self) -> None:
        self._click(self.app._rollback_lumaplay_setup)

    def entry(self) -> Any:
        return pd.get_deployment_manifest_entry(self.game)[0]

    def light_proxy_game(self) -> Dict[str, str]:
        (self.game / "Game.exe").write_bytes(_make_game_exe("x64"))
        (self.game / LOADER).write_bytes(_make_orig_loader_dll("x64"))
        return _files(self.game)

    def luma_game(self) -> Dict[str, str]:
        self.runtime = _populate_clean_runtime(self.tmp / "luma_runtime")
        (self.game / "Game.exe").write_bytes(_build_synthetic_pe(**LUMA_EXE))
        (self.game / "uplay_r1_loader.dll").write_bytes(_build_synthetic_pe(
            arch="x86", is_dll=True, static_imports={"KERNEL32.dll": ["LoadLibraryW"]}, exports=["UPLAY_Startup"]))
        (self.game / "distribution.steam").write_bytes(b"steam")
        self.restart()
        return _files(self.game)

    def sideload_game(self) -> Dict[str, str]:
        (self.game / "Game.exe").write_bytes(_make_game_exe("x64"))
        (self.game / LOADER).write_bytes(_make_ali213_dll("x64"))
        (self.game / "version.dll").write_bytes(
            _build_synthetic_pe(arch="x64", is_dll=True, exports=["ReShadeVersion"]))
        return _files(self.game)


@pytest.fixture
def hub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Hub:
    for module in (pd, lumaplay):
        monkeypatch.setattr(module, "get_writable_data_dir", lambda: tmp_path / "data")
    # Synthetic DLLs with the export that marks each engine, so the tests need no compiled runtime.
    runtime = tmp_path / "proxy_runtime"
    runtime.mkdir()
    for arch, bits in (("x86", "32"), ("x64", "64")):
        for name, exports in {
            "ach_core": ["ACH_CORE_IsUniversalEngine"],
            "uplay_r1_proxy": ["UPLAY_PROXY_IsUniversalBridge", "UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Quit"],
            "uplay_r1_sideload": ["UPLAY_SIDELOAD_IsUniversalBridge", "GetFileVersionInfoA"],
        }.items():
            (runtime / f"{name}{bits}.dll").write_bytes(_build_synthetic_pe(arch=arch, is_dll=True, exports=exports))
    monkeypatch.setattr(pd, "DEFAULT_PROXY_RUNTIME_DIR", runtime)
    return Hub(tmp_path)


# --- Rollback -------------------------------------------------------------------------------------


@pytest.mark.parametrize("restart", [False, True])
def test_rollback_keeps_loader_after_antivirus_removed_the_proxy(hub: Hub, restart: bool) -> None:
    before = hub.light_proxy_game()
    hub.light_proxy()
    (hub.game / LOADER).unlink()  # antivirus quarantines the proxy
    hub.light_proxy()
    if restart:
        hub.restart()
    hub.rollback()
    assert hub.errors == []
    assert _files(hub.game).get(LOADER) == before[LOADER]


def test_rollback_undoes_ach_core_and_then_the_lumaplay_setup_below_it(hub: Hub) -> None:
    before = hub.luma_game()
    hub.luma()
    hub.restart()
    hub.quick_play()
    assert hub.entry()["mode"] == "ach_core"
    hub.restart()
    hub.rollback()
    assert "earlier lumaplay setup is still installed" in hub.infos[-1]
    hub.rollback()
    assert hub.infos[-1] == "Original game files have been restored."
    assert _files(hub.game) == before and hub.entry() is None


def test_rollback_restores_foreign_version_dll_below_ach_core(hub: Hub) -> None:
    before = hub.sideload_game()
    hub.light_proxy()
    assert hub.entry()["mode"] == "sideload_version_iat"
    hub.ach_core()
    hub.ach_core()  # a reinstall must not drop the older record either
    for _ in range(2):
        hub.rollback()
    assert _files(hub.game) == before and hub.entry() is None


@pytest.mark.parametrize("restart", [False, True])
def test_rollback_after_two_lumaplay_setups_restores_the_originals(hub: Hub, restart: bool) -> None:
    before = hub.luma_game()
    hub.luma()
    hub.luma()
    if restart:
        hub.restart()
    hub.rollback()
    assert hub.errors == [] and _files(hub.game) == before


@pytest.mark.parametrize("setup", ["ach_core", "light_proxy"])
def test_dry_run_keeps_the_real_rollback_record(hub: Hub, setup: str) -> None:
    before = hub.light_proxy_game()
    getattr(hub, setup)()
    hub.app.dry_run_var.set(True)
    getattr(hub, setup)()
    hub.rollback()
    assert _files(hub.game) == before


# --- Setup for the right game ---------------------------------------------------------------------


@pytest.mark.parametrize("answer", [False, True])
def test_quick_play_asks_when_the_folder_holds_another_game(hub: Hub, answer: bool) -> None:
    before = hub.light_proxy_game()
    hub.profile = {**GAME, "name": "Black Flag", "exe": "AC4BFSP.exe"}
    hub.restart()
    hub.answer = answer
    hub.quick_play()
    assert any("Black Flag" in q and "Game.exe" in q for q in hub.questions)
    if answer:
        assert hub.launched == ["Game.exe"] and (hub.game / "ach_core.ini").is_file()
    else:
        assert hub.launched == [] and _files(hub.game) == before


def test_quick_play_does_not_ask_for_the_right_game(hub: Hub) -> None:
    hub.light_proxy_game()
    hub.quick_play()
    assert hub.questions == [] and hub.launched == ["Game.exe"]


# --- Live watchers --------------------------------------------------------------------------------


@pytest.mark.parametrize("choice, attr, rel, data", [
    ("RUNE Ubisoft Connect (achievements.cfg)", "rune_root", "user1/77/achievements.cfg",
     b'"achievements"\n{\n"1" { "earned" "1" "time" "1700000001" }\n}\n'),
    ("Official Ubisoft Connect (.spool)", "spool_root", "acct/77.spool", b"\x0a\x02\x08\x01"),
])
def test_app_built_watcher_records_live(tmp_path: Path, choice: str, attr: str, rel: str, data: bytes) -> None:
    app = object.__new__(GUI)
    app._get_runtime_settings_snapshot = lambda: {"selected_adapter": "", "log_override": ""}
    app.mappings_dir = tmp_path / "mappings"
    logs: List[str] = []
    app._log_threadsafe = logs.append
    adapter = app._build_adapter(choice)
    setattr(adapter, attr, tmp_path / "saves")
    writer = GSESavesWriter(gse_saves_root=tmp_path / "gse")
    save = tmp_path / "saves" / rel
    save.parent.mkdir(parents=True)
    out = writer.target_path_for("4242")
    stop = threading.Event()
    thread = threading.Thread(target=adapter.watch_live, args=(GAME, writer, stop), kwargs={"poll_interval": 0.05})
    thread.start()
    try:
        stop.wait(0.3)
        save.write_bytes(data)
        for _ in range(100):
            if out.is_file():
                break
            stop.wait(0.05)
    finally:
        stop.set()
        thread.join()
    assert not [line for line in logs if "error" in line.lower()], logs
    assert json.loads(out.read_text(encoding="utf-8"))["ACH_1"]["earned"] is True


# --- ach_core event journal -----------------------------------------------------------------------


EVENT_TIME = 1_790_000_000


def _event(folder: Path, key: str, ach: int, *, at: int = EVENT_TIME, count: int = 1, **more: Any) -> None:
    record = {"event": "achievement_unlock", "gen": "R1", "raw_id": ach, "mapped_id": ach, "api_key": key,
              "earned_time": at, **more}
    folder.mkdir(parents=True, exist_ok=True)
    with (folder / "ach_core_events.jsonl").open("a", encoding="utf-8", newline="\n") as fh:
        fh.write((json.dumps(record) + "\n") * count)


class Journal:
    def __init__(self, tmp: Path) -> None:
        self.game = tmp / "game"
        self.mappings = tmp / "mappings"
        self.logs: List[str] = []
        self.writer = GSESavesWriter(gse_saves_root=tmp / "gse", relock_log=tmp / "hub" / "relock_times.json")

    def adapter(self) -> AchCoreEventsAdapter:
        return AchCoreEventsAdapter(mappings_dir=self.mappings, on_log=self.logs.append)

    def sync(self, game: Dict[str, Any] = GAME) -> List[str]:
        return [r.api_key for r in self.adapter().sync_existing(game, self.writer, game_dir=self.game)]

    def poll(self, game: Dict[str, Any] = GAME) -> List[str]:
        return [r.api_key for r in self.adapter().poll_once(game, self.writer, game_dir=self.game)]

    def earned(self) -> List[str]:
        return sorted(k for k, v in self.writer.read_achievements("4242").items() if v["earned"])


@pytest.fixture
def journal(tmp_path: Path) -> Journal:
    return Journal(tmp_path)


@pytest.mark.parametrize("reset", [False, True])
def test_relocked_achievements_stay_locked(journal: Journal, reset: bool) -> None:
    _event(journal.game, "ACH_1", 1)
    _event(journal.game, "ACH_2", 2)
    journal.sync()
    before = json.loads(journal.writer.target_path_for("4242").read_text(encoding="utf-8"))
    if reset:
        journal.writer.reset_game_achievements("4242")
    else:
        journal.writer.relock_achievement("4242", "ACH_1")
    left = [] if reset else ["ACH_2"]
    journal.sync()
    journal.poll()  # a new watcher reads the journal from the start
    assert journal.earned() == left
    after = json.loads(journal.writer.target_path_for("4242").read_text(encoding="utf-8"))
    assert {k: set(v) for k, v in after.items()} == {k: set(v) for k, v in before.items()}, "no new fields"

    _event(journal.game, "ACH_1", 1, at=int(time.time()) + 5)  # earned again after the relock
    journal.sync()
    assert "ACH_1" in journal.earned()


def test_relock_in_a_dry_run_is_not_remembered(journal: Journal) -> None:
    _event(journal.game, "ACH_1", 1)
    journal.sync()
    journal.writer.dry_run = True
    journal.writer.reset_game_achievements("4242")
    assert journal.writer.relock_times("4242") == {}


def test_edited_map_line_unlocks_one_achievement(journal: Journal) -> None:
    _event(journal.game, "ACH_2", 1, status="written")
    (journal.game / "ach_core.ini").write_text("[Settings]\nSteamAppId = 4242\n[Map]\n1 = ACH_2\n", encoding="utf-8")
    assert journal.sync() == ["ACH_2"]


def test_key_saved_by_the_dll_wins_over_a_later_override(journal: Journal) -> None:
    journal.mappings.mkdir()
    (journal.mappings / "vgame.json").write_text('{"1": "ACH_9"}', encoding="utf-8-sig")
    _event(journal.game, "ACH_1", 1, status="written")
    _event(journal.game, "Achievement_1", 1, status="written")
    assert journal.sync() == ["ACH_1", "ACH_9"]  # the placeholder is still mapped, also from a file with a BOM


def test_events_of_another_game_are_skipped(journal: Journal) -> None:
    _event(journal.game / "other", "ACH_1", 1, steam_appid="999")
    _event(journal.game / "mine", "ACH_2", 2, steam_appid="4242")
    assert journal.sync() == ["ACH_2"] and journal.poll() == ["ACH_2"]


def test_journal_beside_a_deep_asi_carrier_is_found(journal: Journal) -> None:
    system = journal.game / "src" / "SYSTEM"
    _event(system / "scripts", "ACH_1", 1)
    (system / "ach_core.ini").write_text("[Settings]\nSteamAppId = 4242\n", encoding="utf-8")
    assert journal.sync() == ["ACH_1"] and journal.poll() == ["ACH_1"]


def test_sync_reads_a_long_journal_to_its_end_once_per_key(journal: Journal) -> None:
    _event(journal.game, "ACH_1", 1, count=20_000)
    assert (journal.game / "ach_core_events.jsonl").stat().st_size > 2 * 1024 * 1024
    _event(journal.game, "ACH_2", 2)
    assert journal.sync() == ["ACH_1", "ACH_2"]


def test_damaged_save_file_is_tried_once_per_poll(journal: Journal) -> None:
    game = {**GAME, "achievements": {}}
    for i in range(1, 41):
        _event(journal.game, f"ACH_{i}", i)
    target = journal.writer.target_path_for("4242")
    target.parent.mkdir(parents=True)
    target.write_text('{"ACH_1": {"earn', encoding="utf-8")
    adapter = journal.adapter()
    for _ in range(5):
        adapter.poll_once(game, journal.writer, game_dir=journal.game)
    assert len([line for line in journal.logs if "Could not record" in line]) == 5
    target.write_text("{}", encoding="utf-8")
    adapter.poll_once(game, journal.writer, game_dir=journal.game)
    assert len(journal.earned()) == 40


# --- Editors, settings and other small ones -------------------------------------------------------


def _editor(tmp: Path) -> Any:
    app = object.__new__(GUI)
    app.data_root = tmp / "hub"
    app._get_runtime_settings_snapshot = lambda: {"gse_root": str(tmp / "gse"), "mirror_goldberg": False, "dry_run": False}
    app.file_deployer = mock.Mock()
    app._log_threadsafe = lambda _m: None
    app.editor_file_var, app.editor_mode_var, app.editor_status_label = _Var(), _Var(), mock.Mock()
    app.editor_box = SimpleNamespace(
        text="", get=lambda *_a: app.editor_box.text, delete=lambda *_a: None,
        insert=lambda _i, text: setattr(app.editor_box, "text", text))
    return app


def test_json_editor_saves_into_the_loaded_game_only(tmp_path: Path) -> None:
    errors: List[str] = []
    app = _editor(tmp_path)
    other = {**GAME, "steam_appid": "777"}
    writer = app._build_writer()
    writer.record_unlock("4242", "ACH_1", 1_700_000_001)
    writer.record_unlock("777", "OTHER_9", 1_700_000_002)
    app._current_game = lambda: GAME
    app._load_gse_json_into_editor()
    app._current_game = lambda: other
    with mock.patch.object(app_main, "messagebox", SimpleNamespace(showerror=lambda _t, text: errors.append(text))):
        app._save_editor_content()
        assert errors == [] and set(writer.read_achievements("777")) == {"OTHER_9"}
        writer.record_unlock("4242", "ACH_2", 1_700_000_003)  # unlocked while the editor is open
        app._save_editor_content()
    assert "changed after it was loaded" in errors[0]
    assert set(writer.read_achievements("4242")) == {"ACH_1", "ACH_2"}


def _profile(key: str) -> RegisteredGameProfile:
    return RegisteredGameProfile(game_key=key, exe_name=f"{key}.exe", game_dir="", adapter_name="ach_core")


def test_settings_survive_a_short_lock(tmp_path: Path) -> None:
    config = ConfigManager(tmp_path / "hub_config.json")
    config.register_game(_profile("one"))
    real, calls = Path.read_text, []

    def locked(self: Path, *args: Any, **kwargs: Any) -> str:
        if self == config.config_path and len(calls) < fails:
            calls.append(1)
            raise PermissionError(13, "locked", str(self))
        return real(self, *args, **kwargs)

    fails = 2
    with mock.patch.object(Path, "read_text", locked):
        config.register_game(_profile("two"))
    assert [g.game_key for g in config.load().registered_games] == ["one", "two"]
    fails, _ = 10_000, calls.clear()
    with mock.patch.object(Path, "read_text", locked), pytest.raises(OSError):
        config.register_game(_profile("three"))
    assert [g.game_key for g in config.load().registered_games] == ["one", "two"]


def test_half_an_emoji_does_not_block_saves(tmp_path: Path) -> None:
    writer = GSESavesWriter(gse_saves_root=tmp_path)
    target = writer.target_path_for("4242")
    target.parent.mkdir(parents=True)
    target.write_text('{"ACH_1": {"earned": false, "description": "cut \\ud83d"}}', encoding="utf-8")
    writer.record_unlock("4242", "ACH_2", 1_700_000_001)
    data = json.loads(target.read_text(encoding="utf-8"))
    assert data["ACH_1"]["description"] == "cut \ud83d" and data["ACH_2"]["earned"] is True


def test_far_cry_3_dx11_exe_counts_as_the_game() -> None:
    assert "farcry3_d3d11.exe" in KNOWN_LAUNCHER_CHAINS["farcry3.exe"]


def _dialog(db: Path, shown: List[str]) -> Any:
    """The "Fetch Game" dialog without a window."""
    win = object.__new__(app_main.SchemaFetcherModal)
    games = json.loads(db.read_text(encoding="utf-8"))["games"]
    win.app = SimpleNamespace(db_path=db, _reload_games_db=mock.Mock(), _log_threadsafe=shown.append,
                              _find_game_by_slug=lambda slug: next((g for g in games if g["slug"] == slug), None))
    win.win, win.preview_box, win.fetched = mock.Mock(), mock.Mock(), None
    for name in ("name", "slug", "exe", "uplay_ids", "profile_steam", "prefix", "notes", "status"):
        setattr(win, f"{name}_var", _Var(""))
    win.gen_var, win.arch_var, win.zpad_var = _Var("R1"), _Var("x64"), _Var("0")
    return win


@pytest.fixture
def saved_game(tmp_path: Path) -> Path:
    db = tmp_path / "games_db.json"
    game = {**GAME, "zero_pad": 2, "notes": "old note", "alt_exes": ["Other.exe"]}
    db.write_text(json.dumps({"schema_version": 3, "games": [game]}), encoding="utf-8")
    return db


def test_fetching_a_known_game_keeps_its_values(saved_game: Path) -> None:
    dialog = _dialog(saved_game, [])
    dialog._apply_fetched(FetchedSchema(source="test", game_name="VGame", steam_appid="4242",
                                        achievements={"1": {"api": "NEW_1", "name": "n", "desc": "d"}}))
    dialog._save_profile()
    game = json.loads(saved_game.read_text(encoding="utf-8"))["games"][0]
    assert game["exe"] == "Game.exe" and game["uplay_ids"] == ["77"] and game["key_prefix"] == "ACH_"
    assert game["zero_pad"] == 2 and game["alt_exes"] == ["Other.exe"] and list(game["achievements"]) == ["1"]


def test_a_cleared_field_of_a_known_game_is_cleared(saved_game: Path) -> None:
    dialog = _dialog(saved_game, [])
    dialog.name_var.set("V Game")
    dialog.slug_var.set("vgame")
    dialog.profile_steam_var.set("4242")
    infos: List[str] = []
    with mock.patch.object(app_main, "messagebox", SimpleNamespace(
            showinfo=lambda title, *_a, **_k: infos.append(title), showerror=lambda _t, text, **_k: pytest.fail(text))):
        dialog._save_profile()  # the first click only shows the saved values
        assert infos == ["Game Already in the List"] and dialog.prefix_var.get() == "ACH_"
        dialog.prefix_var.set("")
        dialog.zpad_var.set("0")
        dialog._save_profile()
    game = json.loads(saved_game.read_text(encoding="utf-8"))["games"][0]
    assert game["key_prefix"] == "" and game["zero_pad"] == 0
    assert game["exe"] == "Game.exe" and len(game["achievements"]) == 2, "values that are still shown stay"


def test_ini_edits_survive_several_reinstalls(hub: Hub) -> None:
    hub.light_proxy_game()
    hub.ach_core()
    ini = hub.game / "ach_core.ini"
    ini.write_text(ini.read_text(encoding="utf-8").replace("DebugLog = 1", "DebugLog = 0"), encoding="utf-8")
    for _ in range(3):
        hub.restart()
        hub.ach_core()
        assert "DebugLog = 0" in ini.read_text(encoding="utf-8")


def test_changing_the_slot_leaves_one_ach_core_and_one_rollback(hub: Hub) -> None:
    before = hub.light_proxy_game()
    hub.ach_core()
    hub.app.ach_core_carrier_var.set("dinput8.dll")
    hub.ach_core()
    assert (hub.game / "dinput8.dll").is_file() and not (hub.game / "version.dll").exists()
    hub.rollback()
    assert _files(hub.game) == before


def test_rollback_works_after_the_hub_folder_was_renamed(hub: Hub, monkeypatch: pytest.MonkeyPatch) -> None:
    before = hub.light_proxy_game()
    hub.light_proxy()
    renamed = hub.tmp / "data_new"
    (hub.tmp / "data").rename(renamed)
    for module in (pd, lumaplay):
        monkeypatch.setattr(module, "get_writable_data_dir", lambda: renamed)
    hub.restart()
    hub.rollback()
    assert hub.errors == [] and _files(hub.game) == before


def test_original_is_put_back_when_the_new_file_vanishes(hub: Hub) -> None:
    before = hub.light_proxy_game()
    real, done = file_deployer._atomic_copy_file, []

    def copy(src: Path, dst: Path) -> None:
        real(src, dst)
        if Path(dst).name == LOADER and Path(src).suffix != ".bak" and not done:
            done.append(1)
            Path(dst).unlink()  # antivirus

    with mock.patch.object(file_deployer, "_atomic_copy_file", copy):
        hub.light_proxy()
    assert done and hub.errors and _files(hub.game).get(LOADER) == before[LOADER]


def test_missing_game_list_is_explained() -> None:
    app = object.__new__(GUI)
    app.selected_game_var, app.games, app.game_labels = _Var(), [], []
    with pytest.raises(RuntimeError, match="games_db.json is missing or damaged"):
        app._current_game()


# --- Found by the review of the fixes above -------------------------------------------------------


def _hold(path: Path) -> Any:
    """Makes reading `path` fail as if another program had it open."""
    real = Path.read_text

    def read_text(self: Path, *args: Any, **kwargs: Any) -> str:
        if self == path:
            raise PermissionError(13, "in use", str(self))
        return real(self, *args, **kwargs)

    return mock.patch.object(Path, "read_text", read_text)


@pytest.fixture
def short_waits(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [0.0]
    monkeypatch.setattr(atomic_io, "time", SimpleNamespace(
        monotonic=lambda: clock[0], time=time.time, strftime=time.strftime, localtime=time.localtime,
        sleep=lambda s: clock.__setitem__(0, clock[0] + s)))


def test_locked_relock_times_do_not_bring_achievements_back(journal: Journal, short_waits: None) -> None:
    _event(journal.game, "ACH_1", 1)
    journal.sync()
    journal.writer.reset_game_achievements("4242")
    log = journal.writer.relock_log
    before = log.read_bytes()
    adapter = journal.adapter()
    with _hold(log):
        assert journal.sync() == []
        assert adapter.poll_once(GAME, journal.writer, game_dir=journal.game) == []
        with pytest.raises(OSError):
            journal.writer.relock_achievement("4242", "ACH_2")
    assert log.read_bytes() == before and journal.earned() == []
    _event(journal.game, "ACH_2", 2, at=int(time.time()) + 5)
    adapter.poll_once(GAME, journal.writer, game_dir=journal.game)  # the same watcher goes on afterwards
    assert journal.earned() == ["ACH_2"]


def test_damaged_relock_times_are_kept_aside(journal: Journal) -> None:
    log = journal.writer.relock_log
    log.parent.mkdir(parents=True)
    log.write_text("{broken", encoding="utf-8")
    journal.writer.record_unlock("4242", "ACH_1", 1_700_000_001)
    journal.writer.relock_achievement("4242", "ACH_1")
    assert "ACH_1" in journal.writer.relock_times("4242")
    assert [p.read_text(encoding="utf-8") for p in log.parent.glob("*.corrupt-*")] == ["{broken"]


def test_locked_game_list_is_not_replaced(tmp_path: Path, short_waits: None) -> None:
    own, shipped = tmp_path / "games_db.json", tmp_path / "shipped.json"
    own.write_text(json.dumps({"games": [GAME, {**GAME, "slug": "custom"}]}), encoding="utf-8")
    shipped.write_text(json.dumps({"games": [GAME]}), encoding="utf-8")
    before = own.read_bytes()
    with _hold(own):
        assert len(app_main.load_games_db(own, [shipped])["games"]) == 1
    assert own.read_bytes() == before and len(list(tmp_path.iterdir())) == 2
    own.write_text("{broken", encoding="utf-8")  # a damaged list is still replaced
    assert len(app_main.load_games_db(own, [shipped])["games"]) == 1
    assert json.loads(own.read_text(encoding="utf-8"))["games"][0]["slug"] == "vgame"


@pytest.mark.parametrize("folder", ["light_proxy_game", "sideload_game"])
def test_corrected_mapping_reaches_an_unedited_proxy_ini(hub: Hub, folder: str) -> None:
    getattr(hub, folder)()
    ini = hub.game / "uplay_ach_map.ini"
    hub.profile = {**GAME, "achievements": {"1": {"api": "WRONG"}, "2": {"api": "ACH_2"}}}
    hub.light_proxy()
    assert "WRONG" in ini.read_text(encoding="utf-8")
    hub.profile = GAME
    hub.restart()
    hub.light_proxy()
    text = ini.read_text(encoding="utf-8")
    assert "WRONG" not in text and "1 = ACH_1" in text.replace("1=ACH_1", "1 = ACH_1")
    ini.write_text(text.replace("ACH_2", "MY_KEY"), encoding="utf-8")
    for _ in range(2):  # an edit stays, also over several setups
        hub.restart()
        hub.light_proxy()
        assert "MY_KEY" in ini.read_text(encoding="utf-8")


def test_moving_ach_core_while_the_game_runs_changes_nothing(hub: Hub) -> None:
    before = hub.light_proxy_game()
    hub.ach_core()
    installed = _files(hub.game)
    hub.app.ach_core_carrier_var.set("dinput8.dll")
    real = Path.unlink

    def unlink(self: Path, *args: Any, **kwargs: Any) -> None:
        if self.name == "version.dll":
            raise PermissionError(13, "in use", str(self))
        real(self, *args, **kwargs)

    with mock.patch.object(Path, "unlink", unlink):
        hub.ach_core()
    assert "Close the game" in hub.errors[-1] and _files(hub.game) == installed
    hub.rollback()
    assert _files(hub.game) == before


def test_locked_operation_log_does_not_stop_a_setup(hub: Hub, short_waits: None) -> None:
    before = hub.light_proxy_game()
    hub.light_proxy()
    log = next((hub.tmp / "data").rglob("operation_log.json"))
    hub.rollback()
    with _hold(log):
        hub.light_proxy()
        assert hub.errors == [] and (hub.game / "uplay_ach_map.ini").is_file() and hub.entry() is not None
        hub.rollback()
    assert hub.errors == [] and _files(hub.game) == before
