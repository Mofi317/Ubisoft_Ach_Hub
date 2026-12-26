"""Main-EXE selection (deploy target) vs Quick Play launch target, and the launch session monitor."""

from __future__ import annotations

import ctypes
import sys
import threading
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any, List, Set
from unittest import mock

import pytest

import main as app_main
from core.diagnostics import export_diagnostic_bundle
from core.pe_detector import inspect_game_folder, resolve_known_game_exe
from core.proxy_deployer import deploy_ach_core, resolve_quick_play_launch
from core.watch_runtime import monitor_launch_session
from tests.test_ach_core_integration import _make_ach_core_dll, _sample_game
from tests.test_v130_stage import _exe, _watch_dogs_layout

PLAIN_EXE = {"KERNEL32.dll": ["ExitProcess"]}


def _repack_layout(root: Path) -> Path:
    """Real Watch Dogs repack shape: bigger helpers and a stray game EXE copy in `_*` folders."""
    bin_dir = _watch_dogs_layout(root)
    thin_exe = (bin_dir / "watch_dogs.exe").read_bytes()
    (bin_dir / "LumaPlay_x64.exe").write_bytes(_exe(PLAIN_EXE) + b"\0" * 50_000)
    for rel, data in {
        "_Verify/Verify.exe": _exe(PLAIN_EXE) + b"\0" * 90_000,
        "_Uninstall/unins000.exe": _exe(PLAIN_EXE) + b"\0" * 90_000,
        "_LumaPlay/bin/Watch_Dogs.exe": thin_exe + b"\0" * 60_000,
        "_Steam006/bin/watch_dogs.exe": thin_exe + b"\0" * 80_000,
    }.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return bin_dir


def test_main_exe_and_deploy_target_from_root_and_bin(tmp_path: Path) -> None:
    root = tmp_path / "Watch Dogs"
    bin_dir = _repack_layout(root)
    proxy_dir = tmp_path / "rt"
    proxy_dir.mkdir()
    (proxy_dir / "ach_core64.dll").write_bytes(_make_ach_core_dll("x64"))
    for folder in (root, bin_dir):
        assert inspect_game_folder(folder).main_exe == bin_dir / "watch_dogs.exe"
        rep = deploy_ach_core(
            _sample_game(), folder, proxy_runtime_dir=proxy_dir, dry_run=True,
            backup_root=tmp_path / "bk", manifest_path=tmp_path / "m.json",
        )
        assert rep.ok and rep.target_loader_path == bin_dir / "dinput8.dll"
    assert not (bin_dir / "dinput8.dll").exists()


@pytest.mark.parametrize("helper", ["Verify.exe", "verify_files.exe", "unins001.exe", "LumaPlay_x86.exe"])
def test_helper_exes_are_never_the_game(tmp_path: Path, helper: str) -> None:
    (tmp_path / helper).write_bytes(_exe(PLAIN_EXE) + b"\0" * 9000)
    assert inspect_game_folder(tmp_path).main_exe is None
    (tmp_path / "game.exe").write_bytes(_exe(PLAIN_EXE))
    assert inspect_game_folder(tmp_path).main_exe == tmp_path / "game.exe"


def test_helper_dir_copy_loses_but_is_still_usable_alone(tmp_path: Path) -> None:
    direct = _exe({"uplay_r1_loader64.dll": ["UPLAY_Startup"]})
    crack = tmp_path / "_Crack" / "game.exe"
    crack.parent.mkdir()
    crack.write_bytes(direct + b"\0" * 5000)
    assert inspect_game_folder(tmp_path).main_exe == crack
    real = tmp_path / "bin" / "game.exe"
    real.parent.mkdir()
    real.write_bytes(direct)
    assert inspect_game_folder(tmp_path).main_exe == real


def test_resolve_known_game_exe(tmp_path: Path) -> None:
    (tmp_path / "bin").mkdir()
    exe = tmp_path / "bin" / "Watch_Dogs.exe"
    exe.write_bytes(b"MZ")
    assert resolve_known_game_exe(tmp_path, "watch_dogs.exe") == exe
    assert resolve_known_game_exe(tmp_path, "") is None
    assert resolve_known_game_exe(tmp_path / "missing", "watch_dogs.exe") is None


def test_diagnostics_reports_the_known_game_exe(tmp_path: Path) -> None:
    root = tmp_path / "game"
    (root / "bin").mkdir(parents=True)
    (root / "bin" / "watch_dogs.exe").write_bytes(_exe(PLAIN_EXE))
    (root / "other.exe").write_bytes(_exe(PLAIN_EXE) + b"\0" * 9000)
    out = export_diagnostic_bundle(
        tmp_path / "r.zip", game_entry={"slug": "watch_dogs", "exe": "watch_dogs.exe"}, game_dir=root,
        manifest_path=tmp_path / "m.json", gse_saves_root=tmp_path / "g", goldberg_saves_root=tmp_path / "b",
        ubisoft_config_paths=[],
    )
    with zipfile.ZipFile(out) as zf:
        summary = zf.read("summary.txt").decode("utf-8")
    assert "watch_dogs.exe" in summary and "other.exe" not in summary


@pytest.mark.parametrize("arch", ["x64", "x86"])
def test_launch_target_is_lumaplay_with_its_cwd(tmp_path: Path, arch: str) -> None:
    game = tmp_path / "bin" / "Watch_Dogs.exe"
    launcher = tmp_path / "bin" / f"LumaPlay_{arch}.exe"
    via = resolve_quick_play_launch(game, luma_launcher=launcher)
    assert (via.exe, via.cwd, via.game_exe, via.via_lumaplay) == (launcher, launcher.parent, game, True)
    assert via.watch_exes == ("Watch_Dogs.exe", launcher.name)

    direct = resolve_quick_play_launch(game)
    assert (direct.exe, direct.cwd, direct.via_lumaplay) == (game, game.parent, False)
    assert direct.watch_exes == ("Watch_Dogs.exe",)


def _run_session(timeline: List[Set[str]], step: float = 5.0) -> tuple[str, List[str], int]:
    """Replay one process snapshot per poll; the last one repeats."""
    now = [0.0]
    polls = [0]
    logs: List[str] = []

    def lister() -> Set[str]:
        polls[0] += 1
        assert polls[0] < 500, "session never ended"
        return timeline[min(polls[0] - 1, len(timeline) - 1)]

    def wait(_s: float) -> bool:
        now[0] += step
        return False

    outcome = monitor_launch_session(
        "Watch_Dogs.exe", ("Watch_Dogs.exe", "LumaPlay_x64.exe"), lister, threading.Event(), logs.append,
        clock=lambda: now[0], wait=wait,
    )
    return outcome, logs, polls[0]


def test_session_survives_launcher_exit() -> None:
    luma, game = {"lumaplay_x64.exe"}, {"watch_dogs.exe"}
    # Launcher -> 15s gap -> game alone for a long time -> closed.
    outcome, logs, polls = _run_session([luma, set(), set(), set(), *[game] * 50, set()])
    assert outcome == "exited"
    assert polls > 54  # did not end when LumaPlay went away
    assert any("'Watch_Dogs.exe' is running" in m for m in logs)
    assert not any("WARNING" in m for m in logs)


def test_session_reports_game_that_never_started() -> None:
    outcome, logs, _ = _run_session([{"lumaplay_x64.exe"}, set()])
    assert outcome == "exited" and any("never started" in m for m in logs)
    outcome, logs, _ = _run_session([set()])
    assert outcome == "not_started" and any("did not start" in m for m in logs)


def _fake_app(game_dir: Path, *, luma_ready: bool) -> Any:
    app = object.__new__(app_main.UbisoftAchHubGUI)
    for name, value in {
        "game_dir_var": str(game_dir), "capture_engine_var": "auto", "ach_core_carrier_var": "auto",
        "selected_adapter_var": "",
    }.items():
        setattr(app, name, mock.MagicMock(**{"get.return_value": value}))
    app.games = [{"slug": "watch_dogs", "name": "Watch Dogs", "exe": "watch_dogs.exe", "steam_appid": "243470"}]
    app._current_game = lambda: app.games[0]
    app._watch_thread = None
    app._log_threadsafe = mock.Mock()
    launcher = game_dir / "bin" / "LumaPlay_x64.exe"
    app._is_lumaplay_ready_in_folder = lambda _d: (luma_ready, launcher, None)
    for name in ("_sync_existing", "_start_watcher", "_launch_executable", "_start_launch_session",
                 "_start_proxy_launch_monitor", "_refresh_quick_play_status"):
        setattr(app, name, mock.Mock())
    return app


@pytest.mark.parametrize("luma_ready", [True, False])
def test_quick_play_ach_core_launch_target(tmp_path: Path, luma_ready: bool) -> None:
    bin_dir = _repack_layout(tmp_path)
    app = _fake_app(tmp_path, luma_ready=luma_ready)
    plan = SimpleNamespace(action="launch_ach_core", aw_next_warning=None, ach_core_carrier="dinput8.dll")
    with mock.patch("main.resolve_quick_play_plan", return_value=plan):
        app._quick_setup_and_play()

    expected = bin_dir / ("LumaPlay_x64.exe" if luma_ready else "watch_dogs.exe")
    app._launch_executable.assert_called_once_with(expected, bin_dir)
    launch = app._start_launch_session.call_args.args[0]
    assert launch.game_exe == bin_dir / "watch_dogs.exe"
    # A launcher that exits quickly must not be reported as an early game exit.
    assert app._start_proxy_launch_monitor.called is (not luma_ready)


@pytest.mark.parametrize("outcome", ["exited", "not_started", "stopped"])
def test_session_stops_watcher_only_after_exit(tmp_path: Path, outcome: str) -> None:
    app = _fake_app(tmp_path, luma_ready=True)
    del app._start_launch_session
    app._watch_stop_event = threading.Event()
    app._build_writer = mock.Mock()
    app._build_adapter = mock.Mock()
    launch = resolve_quick_play_launch(tmp_path / "watch_dogs.exe", luma_launcher=tmp_path / "LumaPlay_x64.exe")
    with mock.patch("main.monitor_launch_session", return_value=outcome) as monitor:
        app._start_launch_session(launch).join(timeout=5)
    assert monitor.call_args.args[:2] == ("watch_dogs.exe", ("watch_dogs.exe", "LumaPlay_x64.exe"))
    assert app._watch_stop_event.is_set() is (outcome == "exited")
    assert app._build_adapter.called is (outcome == "exited")


@pytest.mark.skipif(sys.platform != "win32", reason="SetDllDirectoryW is a Windows function")
def test_a_game_does_not_get_the_dll_folder_of_the_packaged_hub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The packaged EXE points Windows at `_internal`; a 64-bit game would load the Hub's VCRUNTIME140.dll from there."""
    kernel32 = ctypes.WinDLL("kernel32")

    def dll_folder() -> str:
        text = ctypes.create_unicode_buffer(1024)
        kernel32.GetDllDirectoryW(1024, text)
        return text.value

    seen: List[str] = []
    before = dll_folder()
    kernel32.SetDllDirectoryW(str(tmp_path))
    try:
        monkeypatch.setattr(app_main.subprocess, "Popen", lambda *_a, **_k: seen.append(dll_folder()))
        app_main.UbisoftAchHubGUI._launch_executable(SimpleNamespace(), tmp_path / "game.exe", tmp_path)
        assert seen == [""]
        assert dll_folder() == str(tmp_path)  # the Hub itself still needs it

        monkeypatch.setattr(app_main.subprocess, "Popen", mock.Mock(side_effect=OSError("no such file")))
        with pytest.raises(OSError):
            app_main.UbisoftAchHubGUI._launch_executable(SimpleNamespace(), tmp_path / "game.exe", tmp_path)
        assert dll_folder() == str(tmp_path)
    finally:
        kernel32.SetDllDirectoryW(before or None)
