"""Setup safety: no files in anti-cheat games, old ach_core builds are updated, user INI edits survive."""

from __future__ import annotations

import hashlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict
from unittest import mock

import pytest

from adapters.lumaplay import deploy_lumaplay_runtime
from core.pe_detector import inspect_game_folder
from core.proxy_deployer import (
    QuickPlayPlan,
    deploy_ach_core,
    deploy_capture_engine,
    get_deployment_manifest_entry,
    merge_ach_core_ini,
    resolve_quick_play_plan,
    rollback_from_manifest_entry,
)
from tests.test_pe_detector import _build_synthetic_pe
from tests.test_v130_compat_check import KNOWN, _game

GAME = {**KNOWN, "slug": "known", "steam_appid": "999", "uplay_ids": ["5"], "key_prefix": "K_",
        "achievements": {"1": {"api": "K_1"}, "2": {"api": "K_2"}}}


def _tree(folder: Path) -> Dict[str, str]:
    return {str(p.relative_to(folder)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in folder.rglob("*") if p.is_file()}


class Env:
    def __init__(self, tmp: Path) -> None:
        self.game = _game(tmp / "game")
        self.runtime = tmp / "runtime"
        self.runtime.mkdir()
        self.backups = tmp / "backups"
        self.manifest = tmp / "manifest.json"
        self.ini = self.game / "ach_core.ini"
        self.dll = self.game / "version.dll"
        self.ship(b"old")

    def ship(self, tail: bytes) -> None:
        pe = _build_synthetic_pe(arch="x86", is_dll=True, exports=["ACH_CORE_IsUniversalEngine"])
        (self.runtime / "ach_core32.dll").write_bytes(pe + tail)

    def install(self, game: Dict[str, Any] = GAME, **kw: Any):
        rep = deploy_ach_core(game, self.game, proxy_runtime_dir=self.runtime, backup_root=self.backups,
                              manifest_path=self.manifest, **kw)
        assert rep.ok, rep.errors
        return rep

    def plan(self) -> QuickPlayPlan:
        return resolve_quick_play_plan(inspect_game_folder(self.game), proxy_runtime_dir=self.runtime,
                                       capture_engine="auto")

    def edit(self, old: str, new: str) -> None:
        text = self.ini.read_text(encoding="utf-8")
        assert old in text
        self.ini.write_text(text.replace(old, new), encoding="utf-8")

    def history(self) -> list[Path]:
        return sorted((self.backups / "ini_history").glob("*.ini"))


@pytest.fixture
def env(tmp_path: Path) -> Env:
    return Env(tmp_path)


@pytest.mark.parametrize("mode", ["auto", "ach_core", "legacy_r1_proxy", "lumaplay"])
def test_every_setup_path_refuses_an_anti_cheat_game(env: Env, mode: str) -> None:
    (env.game / "BattlEye").mkdir()
    before = _tree(env.game)
    if mode == "lumaplay":
        rep: Any = deploy_lumaplay_runtime(GAME, env.game, backup_root=env.backups)
    else:
        rep = deploy_capture_engine(GAME, env.game, mode=mode, proxy_runtime_dir=env.runtime,
                                    backup_root=env.backups, manifest_path=env.manifest)
    assert not rep.ok and "BattlEye" in rep.errors[0]
    assert _tree(env.game) == before


def test_plan_blocks_anti_cheat_even_when_already_installed(env: Env) -> None:
    env.install()
    assert env.plan().action == "launch_ach_core"
    (env.game / "EasyAntiCheat").mkdir()
    assert env.plan().action == "block_anti_cheat"
    # The Hub's files must still be removable.
    entry, _ = get_deployment_manifest_entry(env.game, manifest_path=env.manifest)
    assert entry is not None
    assert rollback_from_manifest_entry(entry, manifest_path=env.manifest, allowed_backup_root=env.backups) == []
    assert not env.dll.exists() and not env.ini.exists()


def test_old_build_is_updated_and_user_settings_survive(env: Env) -> None:
    env.install(write_gse=False)
    env.edit("DebugLog = 1", "; my note\nDebugLog = 0")
    env.edit("[ActionMap]", "[ActionMap]\nMY_ACTION = K_2")
    edited = env.ini.read_bytes()
    env.ship(b"new")
    assert env.plan().action == "update_ach_core"

    env.install()
    text = env.ini.read_text(encoding="utf-8")
    assert env.dll.read_bytes().endswith(b"new")
    assert all(part in text for part in ("; my note", "DebugLog = 0", "MY_ACTION = K_2"))
    assert "WriteGSE = 1" in text and "WriteGSE = 0" not in text
    assert [p.read_bytes() for p in env.history()] == [edited]
    assert env.plan().action == "launch_ach_core"

    # A saved copy of the INI must not make rollback put the INI back.
    entry, _ = get_deployment_manifest_entry(env.game, manifest_path=env.manifest)
    assert entry is not None
    assert rollback_from_manifest_entry(entry, manifest_path=env.manifest, allowed_backup_root=env.backups) == []
    assert not env.dll.exists() and not env.ini.exists()


def test_same_build_keeps_a_deliberate_write_gse_0(env: Env) -> None:
    env.install()
    env.edit("WriteGSE = 1", "WriteGSE = 0")
    env.install()
    assert "WriteGSE = 0" in env.ini.read_text(encoding="utf-8")
    env.install(write_gse=True)
    assert "WriteGSE = 1" in env.ini.read_text(encoding="utf-8")


def test_untouched_ini_is_regenerated_and_identical_reinstall_changes_nothing(env: Env) -> None:
    env.install()
    env.install()
    assert env.history() == []
    env.install({**GAME, "achievements": {"1": {"api": "FIXED_1"}}})
    text = env.ini.read_text(encoding="utf-8")
    assert "1 = FIXED_1" in text and "2 = K_2" not in text and len(env.history()) == 1


def test_ini_of_another_game_is_not_merged(env: Env) -> None:
    env.install()
    env.edit("DebugLog = 1", "DebugLog = 0")
    rep = env.install({**GAME, "steam_appid": "111"})
    text = env.ini.read_text(encoding="utf-8")
    assert "SteamAppId = 111" in text and "DebugLog = 1" in text
    assert any("another game" in w for w in rep.warnings) and len(env.history()) == 1


def test_merge_puts_missing_lines_in_the_right_section() -> None:
    old = "[AchCore]\nSteamAppId = 1\n\n[Map]\n1 = MINE"
    new = "[Settings]\nSteamAppId = 1\nWriteGSE = 1\n\n[Map]\n1 = A\n2 = B\n\n[ActionMap]\nX = C\n"
    assert merge_ach_core_ini(old, new, force=set()) == (
        "[AchCore]\nSteamAppId = 1\nWriteGSE = 1\n\n[Map]\n1 = MINE\n2 = B\n\n[ActionMap]\nX = C\n"
    )


@pytest.mark.parametrize("action,installs", [("update_ach_core", True), ("block_anti_cheat", False)])
def test_quick_play_runs_the_update_and_honours_the_block(env: Env, action: str, installs: bool) -> None:
    from main import UbisoftAchHubGUI

    app = SimpleNamespace(
        game_dir_var=mock.Mock(get=lambda: str(env.game)), capture_engine_var=mock.Mock(),
        ach_core_carrier_var=mock.Mock(), selected_adapter_var=mock.Mock(),
        _resolve_main_exe_for_game=lambda _d: env.game / "Game.exe",
        _is_lumaplay_ready_in_folder=lambda _d: (False, None, None),
    )
    for name in ("_log_threadsafe", "_refresh_quick_play_status", "_one_click_setup_ach_core", "_sync_existing",
                 "_restart_watcher", "_launch_executable", "_start_launch_session", "_start_proxy_launch_monitor"):
        setattr(app, name, mock.Mock())
    app._one_click_setup_ach_core.return_value = SimpleNamespace(dry_run=False)
    plan = QuickPlayPlan(action, "s", "b", "amber", "c", ach_core_carrier="dinput8.dll")
    with mock.patch("main.resolve_quick_play_plan", return_value=plan), mock.patch("main.messagebox"):
        UbisoftAchHubGUI._quick_setup_and_play(app)
    assert app._launch_executable.called is installs
    if installs:
        app._one_click_setup_ach_core.assert_called_once_with(silent_success=True, carrier="dinput8.dll")
    else:
        app._one_click_setup_ach_core.assert_not_called()
