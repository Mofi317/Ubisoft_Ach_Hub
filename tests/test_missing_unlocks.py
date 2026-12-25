"""Problems that players of similar tools reported most: no unlock and no reason, and a proxy that stops the game.

Sources: Achievement Watcher Next #47, #213; PSerban93/Achievements #190; cs.rin.ru t=111722 and t=112169.
"""

from __future__ import annotations

import json
import platform
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

import main as app_main
from core import diagnostics, pe_detector
from core.compat_check import check_game_folder
from core.diagnostics import explain_missing_unlocks, parse_uplay_ach_debug_log
from core.proxy_deployer import deploy_r1_proxy, parse_proxy_log, resolve_quick_play_plan
from tests.test_pe_detector import _build_synthetic_pe

LOADER = "uplay_r1_loader64.dll"
EARN = "UPLAY_ACH_EarnAchievement"
LOADED = ("[2026-12-25 20:40:08][x64] DLL loaded: Self=VERSION.dll | Base=0x7ffa86ab0000 | Orig=ach_core_dynamic (LAZY) | "
          "SteamAppId=371660 | WriteGSE=1 | WriteGoldberg=0 | MapEntries=55 | IdOffset=0 | ProductId=2010 | Exe=Game.exe\n")
HOOKED = f"[2026-12-25 20:40:08][x64] Hooked {LOADER}!UPLAY_Start | RVA=0x1460 | Aliases=1 | Stage1=Stage1-Inline5B\n"
HOOKED_R2 = "[2026-12-25 20:40:08][x64] Hooked upc_r2_loader64.dll!UPC_Init | RVA=0x1460 | Aliases=1 | Stage1=Stage1-Inline5B\n"
STARTED = f"[2026-12-25 20:40:13][x64] UPLAY_Start called -> UplayId=2010 | Module={LOADER}\n"
STARTED_R2 = "[2026-12-25 20:40:13][x64] UPC_Init called -> Version=1 | ProductId=4740 | Module=upc_r2_loader64.dll\n"
UNLOCK = f"[2026-12-25 20:44:20][x64] {EARN} -> RawID=1 | MappedID=1 -> Key=K_1 | Module={LOADER}\n"


def _hints(folder: Path, log: str | None) -> str:
    path = folder / "uplay_ach_debug.log"
    if log is not None:
        path.write_text(log, encoding="utf-8")
    return " ".join(explain_missing_unlocks(parse_uplay_ach_debug_log(path), folder))


@pytest.mark.parametrize("log, expected", [
    (None, "has not loaded the DLL"),
    (LOADED, "normal for a launcher"),
    (LOADED + HOOKED, "closed before it started"),
    (LOADED + HOOKED + STARTED, "sent no unlock"),
    (LOADED + HOOKED + STARTED + UNLOCK, "Saved, but no popup?"),
], ids=["DLL not loaded", "launcher only", "closed early", "nothing sent", "unlock saved"])
def test_the_most_likely_reason_is_named(tmp_path: Path, log: str | None, expected: str) -> None:
    assert expected in _hints(tmp_path, log)


T = "[2026-12-25 20:44:20][x64] "
FAILED = T + "GSE Saves [failed] -> C:\\s\\achievements.json (K_1)\n"


@pytest.mark.parametrize("log, expected", [
    (LOADED + HOOKED + STARTED + UNLOCK + T + "ERROR: C:\\s\\achievements.json is damaged and was left as it is; K_1 was not saved.\n"
     + FAILED, "is damaged and was left as it is"),
    (LOADED.replace("WriteGSE=1", "WriteGSE=0") + HOOKED + STARTED + UNLOCK, "does not save it by itself"),
    (LOADED.replace("SteamAppId=371660", "SteamAppId=(not set)") + HOOKED + STARTED + UNLOCK, "does not save it by itself"),
    (LOADED + HOOKED + STARTED + UNLOCK + T + "WARNING: C:\\s is locked by another program; will try K_1 again.\n" + FAILED
     + T + "Saved in the background: K_1\n", "Saved, but no popup?"),
    (LOADED + HOOKED + STARTED + UNLOCK + FAILED + T + "Saved in the background: K_10\n", "could not be saved"),
], ids=["damaged file", "WriteGSE=0", "no SteamAppId", "saved a little later", "another one was saved later"])
def test_an_unlock_counts_as_saved_only_if_it_was(tmp_path: Path, log: str, expected: str) -> None:
    hints = _hints(tmp_path, log)
    assert expected in hints and ("Saved, but no popup?" in hints) == (expected == "Saved, but no popup?")


def test_both_log_readers_understand_a_missing_steam_app_id(tmp_path: Path) -> None:
    log = tmp_path / "uplay_ach_debug.log"
    proxy = LOADED.replace("ach_core_dynamic (LAZY)", "uplay_r1_orig64.dll (LOADED)")
    log.write_text(proxy.replace("SteamAppId=371660", "SteamAppId=(not set)"), encoding="utf-8")
    report, summary = parse_proxy_log(log), parse_uplay_ach_debug_log(log)
    assert report.steam_appid is None and summary.steam_appid is None
    assert report.self_dll == summary.carrier_dll == "VERSION.dll"
    assert report.issues == ["SteamAppId was not set in uplay_ach_map.ini."]


@pytest.mark.parametrize("value, state, mentioned", [(0, "off", False), (1, "on", True), (2, "evaluation", False), (None, "not available", False)])
def test_smart_app_control_is_mentioned_only_while_it_blocks(tmp_path: Path, value: int | None, state: str, mentioned: bool) -> None:
    winreg = pytest.importorskip("winreg")
    query = mock.Mock(side_effect=FileNotFoundError) if value is None else mock.Mock(return_value=(value, winreg.REG_DWORD))
    with mock.patch.object(winreg, "OpenKey", mock.MagicMock()), mock.patch.object(winreg, "QueryValueEx", query):
        assert diagnostics.smart_app_control_state() == state
        assert ("Smart App Control" in _hints(tmp_path, None)) == mentioned
        assert "Smart App Control" not in _hints(tmp_path, LOADED + HOOKED + STARTED)  # the DLL was loaded


def test_the_bug_report_says_what_happened(tmp_path: Path) -> None:
    game = _game(tmp_path, "Game.exe", ["UPLAY_Start", EARN])
    (game / "uplay_ach_debug.log").write_text(LOADED + HOOKED + STARTED, encoding="utf-8")
    (game / "ach_core.ini").write_text(f"[Settings]\nSteamAppId=371660\nGamesDbPath={Path.home()}\\games_db.json\n", encoding="utf-8")
    with mock.patch.object(diagnostics, "smart_app_control_state", return_value="on"):
        report = diagnostics.export_diagnostic_bundle(
            tmp_path / "report.zip", {"name": "G", "steam_appid": "371660", "uplay_ids": ["2010"]}, game,
            manifest_path=tmp_path / "none.json", gse_saves_root=tmp_path, goldberg_saves_root=tmp_path, ubisoft_config_paths=[])
    with zipfile.ZipFile(report) as bundle:
        summary, ini = bundle.read("summary.txt").decode("utf-8"), bundle.read("ach_core.ini").decode("utf-8")
    assert "SMART_APP_CONTROL_ON" in summary and "sent no unlock" in summary and platform.version() in summary
    assert "SteamAppId=371660" in ini and str(Path.home()) not in ini


def test_only_the_last_session_counts(tmp_path: Path) -> None:
    assert "sent no unlock" in _hints(tmp_path, LOADED + HOOKED + STARTED + UNLOCK + LOADED + HOOKED + STARTED)


@pytest.mark.parametrize("ini, mentioned", [("[Settings]\nTicket =\n", True), ("[Settings]\nTicket = abc\n", False), (None, False)])
def test_an_empty_ticket_is_mentioned_for_r2_games_only(tmp_path: Path, ini: str | None, mentioned: bool) -> None:
    if ini is not None:
        (tmp_path / "upc_r2.ini").write_text(ini, encoding="utf-8")
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    assert ("Ticket" in _hints(tmp_path, LOADED + HOOKED_R2 + STARTED_R2)) == mentioned
    assert "Ticket" not in _hints(tmp_path, LOADED + HOOKED + STARTED)
    assert all((tmp_path / name).read_bytes() == data for name, data in before.items())  # the Hub never writes it


@pytest.mark.parametrize("engine_line", [LOADED, LOADED.replace("ach_core_dynamic (LAZY)", "uplay_r1_orig64.dll (LOADED)")],
                         ids=["ach_core", "light proxy"])
def test_the_check_game_log_button_shows_what_to_check(tmp_path: Path, engine_line: str) -> None:
    (tmp_path / "Game.exe").write_bytes(_build_synthetic_pe(arch="x64", static_imports={LOADER: [EARN]}))
    (tmp_path / "uplay_ach_debug.log").write_text(engine_line + HOOKED + STARTED, encoding="utf-8")
    app = object.__new__(app_main.UbisoftAchHubGUI)
    app.game_dir_var = SimpleNamespace(get=lambda: str(tmp_path))
    app._resolve_main_exe_for_game = lambda folder: None
    app._log_threadsafe = lambda text: None
    with mock.patch.object(app_main, "messagebox") as box:
        app._check_lumaplay_log()
    shown = " ".join(str(call) for call in box.method_calls)
    assert "What to check:" in shown and "sent no unlock" in shown


def _game(root: Path, exe: str, functions: list[str], *, engine: list[str] | None = None, text: bytes = b"",
          signed: bool = True) -> Path:
    loader = {LOADER: functions}
    imports = {"KERNEL32.dll": ["CreateFileW"], **({"Engine.dll": ["Run"]} if engine else loader)}
    (root / exe).write_bytes(_build_synthetic_pe(arch="x64", static_imports=imports) + text)
    if engine:
        (root / "Engine.dll").write_bytes(
            _build_synthetic_pe(arch="x64", is_dll=True, static_imports={LOADER: engine}, exports=["Run"]))
    (root / LOADER).write_bytes(_build_synthetic_pe(
        arch="x64", is_dll=True, static_imports={"KERNEL32.dll": ["LoadLibraryW"]}, exports=["UPLAY_Start", EARN],
        cert_signer="Ubisoft Entertainment" if signed else None))
    return root


def _deploy(root: Path, proxy_exports: list[str]):
    proxies = root / "proxies"
    proxies.mkdir()
    (proxies / "uplay_r1_proxy64.dll").write_bytes(_build_synthetic_pe(
        arch="x64", is_dll=True, exports=["UPLAY_PROXY_IsUniversalBridge", *proxy_exports]))
    game = {"slug": "g", "name": "G", "steam_appid": "1", "uplay_ids": ["1"], "key_prefix": "K_", "achievements": {}}
    before = {p.name for p in root.iterdir()}
    report = deploy_r1_proxy(game, root, proxy_runtime_dir=proxies, backup_root=root / "backups", manifest_path=root / "manifest.json")
    return report, {p.name for p in root.iterdir()} == before


@pytest.mark.parametrize("exe, text", [
    ("Watch_Dogs.exe", b""),
    ("WatchDogs2.exe", b""),
    ("Other.exe", b"Error %d checking DLL signature!"),
    ("Other.exe", "Error %d checking DLL signature!".encode("utf-16-le")),
], ids=["Watch_Dogs", "Watch Dogs 2", "ASCII message", "UTF-16 message"])
def test_no_light_proxy_if_the_game_checks_its_loader(tmp_path: Path, exe: str, text: bytes) -> None:
    root = _game(tmp_path, exe, ["UPLAY_Start", EARN], text=text)
    assert "light_proxy" not in check_game_folder(root, []).methods
    report, untouched = _deploy(root, ["UPLAY_Start", EARN])
    assert not report.ok and untouched and "ach_core" in report.errors[0]


@pytest.mark.parametrize("exe", ["FarCry4.exe", "WatchDogs2.exe"])
def test_a_crack_with_its_own_loader_may_use_the_light_proxy(tmp_path: Path, exe: str) -> None:
    # Far Cry 4 with 3DM's loader passed a live test with the Light Proxy; original copies show the error message.
    root = _game(tmp_path, exe, ["UPLAY_Start", EARN], text=b"Error %d checking DLL signature!", signed=False)
    assert "light_proxy" in check_game_folder(root, []).methods
    report, _untouched = _deploy(root, ["UPLAY_Start", EARN])
    assert report.ok, report.errors


@pytest.mark.parametrize("engine, bundled, ready, action", [
    ("auto", False, False, "setup_ach_core"),
    ("auto", True, False, "setup_lumaplay_strict"),
    ("auto", False, True, "launch_lumaplay"),
    ("ach_core", True, False, "setup_ach_core"),
], ids=["Public package", "LumaPlay in the package", "LumaPlay in the game", "the player chose ach_core"])
def test_watch_dogs_can_be_set_up_without_lumaplay(tmp_path: Path, engine: str, bundled: bool, ready: bool, action: str) -> None:
    (tmp_path / "game").mkdir()
    root = _game(tmp_path / "game", "Watch_Dogs.exe", ["UPLAY_Start", EARN])
    proxies, luma = tmp_path / "runtime" / "proxy", tmp_path / "runtime" / "lumaplay" / "x64"
    proxies.mkdir(parents=True)
    luma.mkdir(parents=True)
    (proxies / "ach_core64.dll").write_bytes(
        _build_synthetic_pe(arch="x64", is_dll=True, exports=["ACH_CORE_IsUniversalEngine"]))
    if bundled:
        (luma / "LumaPlay_x64.exe").write_bytes(b"MZ")
    plan = resolve_quick_play_plan(pe_detector.inspect_game_folder(root), strict_sig=True, luma_ready=ready,
                                   proxy_runtime_dir=proxies, capture_engine=engine)
    assert plan.action == action


def test_updating_the_light_proxy_looks_at_the_original_loader(tmp_path: Path) -> None:
    root = _game(tmp_path, "Game.exe", ["UPLAY_Start", EARN], signed=False)
    assert _deploy(root, ["UPLAY_Start", EARN])[0].ok
    game = {"slug": "g", "name": "G", "steam_appid": "1", "uplay_ids": ["1"], "key_prefix": "K_", "achievements": {}}
    again = deploy_r1_proxy(game, root, proxy_runtime_dir=root / "proxies", backup_root=root / "backups",
                            manifest_path=root / "manifest.json")
    assert again.ok, again.errors


@pytest.mark.parametrize("engine", [None, ["UPLAY_Start", EARN, "UPLAY_NEW_Function"]], ids=["in the EXE", "in the engine DLL"])
def test_no_light_proxy_if_it_lacks_a_function(tmp_path: Path, engine: list[str] | None) -> None:
    root = _game(tmp_path, "Game.exe", ["UPLAY_Start", EARN, "UPLAY_NEW_Function"], engine=engine)
    report, untouched = _deploy(root, ["UPLAY_Start", EARN])
    assert not report.ok and untouched and "UPLAY_NEW_Function" in report.errors[0] and "ach_core" in report.errors[0]


def test_the_light_proxy_still_works_for_other_games(tmp_path: Path) -> None:
    root = _game(tmp_path, "Game.exe", ["UPLAY_Start", EARN])
    assert "light_proxy" in check_game_folder(root, []).methods
    report, untouched = _deploy(root, ["UPLAY_Start", EARN])
    assert report.ok and not untouched, report.errors


def test_uplay_ids_belong_to_one_game_each() -> None:
    games = json.loads((Path(__file__).resolve().parents[1] / "games_db.json").read_text(encoding="utf-8"))["games"]
    ids = [uplay_id for game in games for uplay_id in game["uplay_ids"]]
    assert len(ids) == len(set(ids)) and all(uplay_id.isdigit() for uplay_id in ids)
    by_slug = {game["slug"]: game["uplay_ids"] for game in games}
    assert "59" in by_slug["ac_revelations"] and "101" in by_slug["far_cry_3"]  # the Steam editions, BalTor02/UbiSlot#4


def test_known_loader_checks_are_lower_case() -> None:
    assert all(name == name.lower() for name in pe_detector.LOADER_CHECK_EXES)
