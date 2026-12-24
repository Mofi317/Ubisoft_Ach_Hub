"""Compatibility check: one small fake game folder per verdict."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Dict, List, Optional

import pytest

from core import compat_check as cc
from tests.test_pe_detector import _build_synthetic_pe

KNOWN = {"name": "Known Game", "exe": "Game.exe", "generation": "R1", "arch": "x86"}


def _game(
    root: Path, *, arch: str = "x86", loader: Optional[str] = "uplay_r1_loader.dll",
    funcs: Optional[List[str]] = None, carrier: bool = True, loader_file: bool = True,
) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    imports: Dict[str, List[str]] = {"KERNEL32.dll": ["ExitProcess"]}
    if carrier:
        imports["VERSION.dll"] = ["GetFileVersionInfoA"]
    if loader:
        imports[loader] = funcs if funcs is not None else ["UPLAY_Init", "UPLAY_ACH_EarnAchievement"]
        if loader_file:
            (root / loader).write_bytes(_build_synthetic_pe(arch=arch, is_dll=True, exports=["UPLAY_Init"]))
    (root / "Game.exe").write_bytes(_build_synthetic_pe(arch=arch, static_imports=imports))
    return root


def test_supported_when_same_kind_was_live_tested(tmp_path: Path) -> None:
    r = cc.check_game_folder(_game(tmp_path / "g"), [KNOWN])
    assert (r.verdict, r.api, r.arch, r.game) == (cc.SUPPORTED, "R1", "x86", "Known Game")
    assert r.methods == [cc.LIGHT_PROXY, cc.ACH_CORE]


def test_unconfirmed_when_kind_has_no_live_test(tmp_path: Path) -> None:
    folder = _game(tmp_path / "g", loader="upc_r2_loader.dll", funcs=["UPC_AchievementUnlock"])
    r = cc.check_game_folder(folder, [{**KNOWN, "generation": "R2"}])
    assert r.verdict == cc.UNCONFIRMED and "live test" in " ".join(r.reasons)


def test_unknown_game_and_database_mismatch_are_unconfirmed(tmp_path: Path) -> None:
    folder = _game(tmp_path / "g")
    assert "games_db.json" in cc.check_game_folder(folder, []).reasons[0]
    r = cc.check_game_folder(folder, [{**KNOWN, "arch": "x64", "generation": "R2"}])
    assert r.verdict == cc.UNCONFIRMED and len([x for x in r.reasons if "lists" in x]) == 2


def test_missing_achievement_import_is_unconfirmed(tmp_path: Path) -> None:
    r = cc.check_game_folder(_game(tmp_path / "g", funcs=["UPLAY_Init"]), [KNOWN])
    assert r.verdict == cc.UNCONFIRMED and "achievement function" in r.reasons[0]


def test_no_fitting_method_is_unconfirmed(tmp_path: Path) -> None:
    r = cc.check_game_folder(_game(tmp_path / "g", carrier=False, loader_file=False), [KNOWN])
    assert r.verdict == cc.UNCONFIRMED and r.methods == []


def test_foreign_version_dll_rules_out_ach_core_only(tmp_path: Path) -> None:
    folder = _game(tmp_path / "g")
    (folder / "version.dll").write_bytes(_build_synthetic_pe(arch="x86", is_dll=True, exports=["Other"]))
    r = cc.check_game_folder(folder, [KNOWN])
    assert r.methods == [cc.LIGHT_PROXY] and "another tool" in " ".join(r.reasons)


@pytest.mark.parametrize("marker,is_dir", [("EasyAntiCheat", True), ("BattlEye", True), ("start_protected_game.exe", False)])
def test_anti_cheat_is_never_supported(tmp_path: Path, marker: str, is_dir: bool) -> None:
    folder = _game(tmp_path / "g" / "bin").parent
    target = folder / marker
    if is_dir:
        target.mkdir()
    else:
        target.write_bytes(b"MZ")
    # Found from the game root and also when the user points at the bin folder.
    for start in (folder, folder / "bin"):
        r = cc.check_game_folder(start, [KNOWN])
        assert r.verdict == cc.UNSUPPORTED and "ban" in r.reasons[0]


def test_games_without_an_achievement_api(tmp_path: Path) -> None:
    assert cc.check_game_folder(_game(tmp_path / "a", loader=None), []).verdict == cc.UNSUPPORTED
    orbit = _game(tmp_path / "b", loader="ubiorbitapi_r2_loader.dll", funcs=["OrbitStart"])
    assert cc.check_game_folder(orbit, []).verdict == cc.UNSUPPORTED
    dynamic = _game(tmp_path / "c", loader=None)
    with (dynamic / "Game.exe").open("ab") as fh:
        fh.write("upc_r2_loader64.dll".encode("utf-16-le"))
    assert cc.check_game_folder(dynamic, []).verdict == cc.UNCONFIRMED
    (tmp_path / "empty").mkdir()
    assert cc.check_game_folder(tmp_path / "empty", []).verdict == cc.UNSUPPORTED


def test_library_folder_is_split_into_games_and_nothing_is_written(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _game(tmp_path / "One" / "bin")
    _game(tmp_path / "Two")
    (tmp_path / "Support").mkdir()

    def snap() -> Dict[str, str]:
        return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in tmp_path.rglob("*") if p.is_file()}

    before = snap()
    assert [Path(r.folder).name for r in cc.check_path(tmp_path, [KNOWN])] == ["One", "Two"]
    assert len(cc.check_path(tmp_path / "One", [KNOWN])) == 1
    assert cc.main([str(tmp_path), "--json", "--coverage"]) == 0
    assert cc.main([str(tmp_path / "missing")]) == 2
    assert "R1 x64" in capsys.readouterr().out
    assert snap() == before


def test_coverage_counts_every_known_game() -> None:
    games = cc.load_games_db()
    assert sum(n for _a, _b, n, _t in cc.coverage(games)) == len(games)


def test_every_exe_name_points_to_one_game(tmp_path: Path) -> None:
    """Two games with the same EXE name would silently get each other's achievements."""
    from core.detector import match_game_by_exe

    games = cc.load_games_db()
    names = [g["exe"].lower() for g in games if g["exe"]]
    assert len(names) == len(set(names))
    assert {g["slug"] for g in games if not g["exe"]} == {
        "ac_chronicles_china", "ac_chronicles_india", "ac_chronicles_russia"
    }
    (tmp_path / "ACCGame-Win32-Shipping.exe").write_bytes(b"MZ")
    assert match_game_by_exe(tmp_path, {"games": games}) == (None, None)
    (tmp_path / "fc3_blooddragon_d3d11.exe").write_bytes(b"MZ")
    found, _exe = match_game_by_exe(tmp_path, {"games": games})
    assert found is not None and found["slug"] == "far_cry_3_blood_dragon"


def test_achievement_counts_match_the_entries() -> None:
    for game in cc.load_games_db():
        assert game["achievement_count"] == len(game["achievements"]), game["slug"]
