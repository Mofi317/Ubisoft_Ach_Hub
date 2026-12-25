"""Check Game Log suggests another method only if the log gives a reason, and LumaPlay only as the last one that fits."""

from __future__ import annotations

import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

import main as app_main
from core import diagnostics
from core.compat_check import ACH_CORE, LIGHT_PROXY, LUMAPLAY, SIDELOAD, methods_to_try
from core.diagnostics import suggest_next_step
from core.pe_detector import inspect_game_folder
from core.proxy_deployer import deploy_r1_proxy, resolve_quick_play_plan
from tests.test_missing_unlocks import EARN, HOOKED, LOADED, LOADER, STARTED, UNLOCK, _game
from tests.test_pe_detector import _build_synthetic_pe

QUIET = LOADED + HOOKED + STARTED
LAUNCHER = LOADED  # the DLL was loaded, but no Ubisoft loader
PROXY = LOADED.replace("ach_core_dynamic (LAZY)", "uplay_r1_orig64.dll (LOADED)").replace(" | ProductId=2010 | Exe=Game.exe", "")
SIDE = PROXY.replace("\n", " | Mode=SIDELOAD_IAT(Game.exe)\n")
R1 = [ACH_CORE, LIGHT_PROXY, LUMAPLAY]
NOT_LUMA = [ACH_CORE, LIGHT_PROXY]


def _step(folder: Path, log: str, methods: list[str]) -> str:
    path = folder / "uplay_ach_debug.log"
    path.write_text(log, encoding="utf-8")
    return suggest_next_step(path, methods)


@pytest.mark.parametrize("log", [
    "", QUIET, QUIET * 2, QUIET * 5 + UNLOCK, QUIET + UNLOCK + QUIET * 6, LAUNCHER, (LAUNCHER + QUIET) * 2, PROXY * 2,
    PROXY + UNLOCK + PROXY * 5, (LOADED + HOOKED) * 6,
], ids=["empty log", "one quiet session", "two", "unlock in the last one", "it worked before", "launcher only", "launcher and game",
        "proxy, two", "proxy worked before", "always closed early"])
def test_without_a_reason_nothing_is_suggested(tmp_path: Path, log: str) -> None:
    assert _step(tmp_path, log, R1) == ""


@pytest.mark.parametrize("log, methods, expected", [
    (QUIET * 3, R1, "Install Light Proxy"),
    ((LAUNCHER + QUIET) * 3, R1, "Install Light Proxy"),
    (LAUNCHER * 2, R1, "never found a Ubisoft loader"),
    (PROXY * 3, R1, "installs ach_core"),
    (QUIET * 3 + PROXY * 3, R1, "Try LumaPlay"),
    (PROXY * 3 + QUIET * 3, R1, "Try LumaPlay"),
    (QUIET * 3 + PROXY * 3, NOT_LUMA, "Export Bug Report"),
    (QUIET + UNLOCK + PROXY * 3, R1, "installs ach_core"),
    (QUIET * 3, [ACH_CORE, SIDELOAD, LUMAPLAY], "installs the side-load"),
    (QUIET * 3 + SIDE * 3, [ACH_CORE, SIDELOAD, LUMAPLAY], "Try LumaPlay"),
    (QUIET * 3, [ACH_CORE], "Export Bug Report"),
    (QUIET * 3, [], "Export Bug Report"),
], ids=["ach_core quiet", "with a launcher", "no loader found", "proxy quiet", "both quiet", "both quiet, other order", "both quiet, no LumaPlay",
        "back to what worked", "ALI213", "ALI213, both quiet", "nothing else fits", "unknown game"])
def test_the_next_method_fits_what_was_tried(tmp_path: Path, log: str, methods: list[str], expected: str) -> None:
    step = _step(tmp_path, log, methods)
    assert expected in step
    assert ("LumaPlay" in step) == (expected == "Try LumaPlay")


def test_the_named_buttons_exist_in_that_tab() -> None:
    source = Path(app_main.__file__).read_text(encoding="utf-8")
    start = source.index("def _build_quick_play_tab")
    quick_play = source[start:source.index("\n    def ", start)]
    steps = " ".join(diagnostics._METHOD_STEPS.values())
    for button in ("Rollback Last Setup", "Install Light Proxy", "Install LumaPlay"):
        assert button in steps and f'text="{button}"' in quick_play


@pytest.mark.parametrize("loader, functions, fits", [
    (LOADER, ["UPLAY_Start", EARN], True),
    ("uplay_r2_loader64.dll", ["UPC_Init", "UPC_AchievementUnlock"], False),
    (LOADER, ["UPLAY_Init", "UPLAY_ACH_Write"], False),
    ("Other.dll", ["Run"], False),
], ids=["R1", "R2", "2011", "API not visible"])
def test_lumaplay_is_only_for_newer_r1_games(tmp_path: Path, loader: str, functions: list[str], fits: bool) -> None:
    (tmp_path / "Game.exe").write_bytes(_build_synthetic_pe(arch="x64", static_imports={loader: functions, "VERSION.dll": ["VerQueryValueW"]}))
    assert (LUMAPLAY in methods_to_try(inspect_game_folder(tmp_path, main_exe=tmp_path / "Game.exe"))) == fits


@pytest.mark.parametrize("engine, action", [("auto", "launch_proxy"), ("legacy_r1_proxy", "launch_proxy"), ("ach_core", "setup_ach_core")])
def test_quick_play_keeps_a_proxy_that_the_player_installed(tmp_path: Path, engine: str, action: str) -> None:
    root, proxies = tmp_path / "game", tmp_path / "proxies"
    root.mkdir()
    proxies.mkdir()
    _game(root, "Game.exe", ["UPLAY_Start", EARN], signed=False)
    (proxies / "uplay_r1_proxy64.dll").write_bytes(
        _build_synthetic_pe(arch="x64", is_dll=True, exports=["UPLAY_PROXY_IsUniversalBridge", "UPLAY_Start", EARN]))
    (proxies / "ach_core64.dll").write_bytes(_build_synthetic_pe(arch="x64", is_dll=True, exports=["ACH_CORE_IsUniversalEngine"]))
    game = {"slug": "g", "name": "G", "steam_appid": "1", "uplay_ids": ["1"], "key_prefix": "K_", "achievements": {}}
    assert deploy_r1_proxy(game, root, proxy_runtime_dir=proxies, backup_root=tmp_path / "b", manifest_path=tmp_path / "m.json").ok
    assert resolve_quick_play_plan(inspect_game_folder(root), proxy_runtime_dir=proxies, capture_engine=engine).action == action


@pytest.mark.parametrize("log, shown", [(QUIET * 3, True), (PROXY * 3, True), (QUIET, False)], ids=["ach_core", "proxy", "no reason"])
def test_the_button_and_the_bug_report_show_it(tmp_path: Path, log: str, shown: bool) -> None:
    root = _game(tmp_path, "Game.exe", ["UPLAY_Start", EARN])
    (root / "uplay_ach_debug.log").write_text(log, encoding="utf-8")
    before = {p.name: p.read_bytes() for p in root.iterdir()}
    app = object.__new__(app_main.UbisoftAchHubGUI)
    app.game_dir_var = SimpleNamespace(get=lambda: str(root))
    app._resolve_main_exe_for_game = lambda folder: None
    app._log_threadsafe = lambda text: None
    with mock.patch.object(app_main, "messagebox") as box:
        app._check_lumaplay_log()
    assert ("Next step:" in " ".join(str(call) for call in box.method_calls)) == shown
    assert {p.name: p.read_bytes() for p in root.iterdir()} == before  # only advice
    report = diagnostics.export_diagnostic_bundle(tmp_path / "report.zip", {"name": "G", "steam_appid": "1", "uplay_ids": ["2010"]}, root,
                                                  manifest_path=tmp_path / "none.json", gse_saves_root=tmp_path,
                                                  goldberg_saves_root=tmp_path, ubisoft_config_paths=[])
    with zipfile.ZipFile(report) as bundle:
        assert ("Next Step: none" in bundle.read("summary.txt").decode("utf-8")) != shown
