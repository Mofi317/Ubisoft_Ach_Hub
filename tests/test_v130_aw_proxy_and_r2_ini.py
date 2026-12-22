"""v1.3.0: AW Next achievement-proxy detection, R2 INI diagnostics, and proxy export coverage."""

from __future__ import annotations

import re
import zipfile
from pathlib import Path
from typing import List

import pytest

from core.detector import AW_NEXT_PROXY_BACKUP_DIR_NAME, check_config_files, detect_aw_next_uplay_fix
from core.diagnostics import diagnose_r2_ini, export_diagnostic_bundle

NATIVE = Path(__file__).resolve().parents[1] / "native_proxy"
AW_INI = "[Settings]\r\nSteamAppId=220240\r\nRawUnmappedIds=1\r\nDebugLog=0\r\n\r\n[Map]\r\n1=FarCry3_Ach_1\r\n"
HUB_INI = "[Settings]\nSteamAppId=220240\nIdOffset=0\n\n[Achievements]\n1=FarCry3_Ach_1\n"


def _proxied_game(root: Path, ini: str, loader: str = "uplay_r1_loader.dll", orig: str = "uplay_r1_orig32.dll") -> Path:
    root.mkdir(parents=True)
    (root / loader).write_bytes(b"PROXY")
    (root / orig).write_bytes(b"ORIGINAL")
    (root / "uplay_ach_map.ini").write_text(ini, encoding="utf-8", newline="")
    return root


def _codes(flags: List[str]) -> List[str]:
    return [f.split(":", 1)[0] for f in flags]


@pytest.mark.parametrize(
    "loader,orig",
    [("uplay_r1_loader.dll", "uplay_r1_orig32.dll"), ("upc_r2_loader64.dll", "uplay_r2_orig64.dll")],
)
def test_aw_next_proxy_detected_in_exe_dir(tmp_path: Path, loader: str, orig: str) -> None:
    exe_dir = _proxied_game(tmp_path / "FC3" / "bin", AW_INI, loader, orig)
    (tmp_path / "FC3" / AW_NEXT_PROXY_BACKUP_DIR_NAME / "2026-12-22").mkdir(parents=True)
    rep = detect_aw_next_uplay_fix(tmp_path / "FC3", exe_dir)
    assert rep.detected and rep.proxy_installed
    assert rep.replaced_loaders == (loader,)
    assert "achievement proxy is already installed" in rep.message


def test_hub_own_proxy_is_not_reported_as_aw_next(tmp_path: Path) -> None:
    exe_dir = _proxied_game(tmp_path / "game", HUB_INI)
    assert detect_aw_next_uplay_fix(exe_dir).detected is False
    # A left-over AW backup folder next to the Hub's own proxy must not trigger it either.
    (exe_dir / AW_NEXT_PROXY_BACKUP_DIR_NAME).mkdir()
    assert detect_aw_next_uplay_fix(exe_dir).detected is False


def test_aw_next_ini_without_preserved_original_is_not_active(tmp_path: Path) -> None:
    exe_dir = _proxied_game(tmp_path / "game", AW_INI)
    (exe_dir / "uplay_r1_orig32.dll").unlink()
    assert detect_aw_next_uplay_fix(exe_dir).detected is False


def test_r2_ini_clean_or_absent_gives_no_flags(tmp_path: Path) -> None:
    assert diagnose_r2_ini(tmp_path) == []
    (tmp_path / "upc_r2.ini").write_text("[Settings]\nAchievements = 1\n", encoding="utf-8")
    assert diagnose_r2_ini(tmp_path) == []
    (tmp_path / "upc_r2.ini").write_text("[Settings]\nTicket = abc\n", encoding="utf-8")
    assert diagnose_r2_ini(tmp_path) == []


def test_r2_ini_shadowed_reads_upc_first(tmp_path: Path) -> None:
    (tmp_path / "uplay_r2.ini").write_text("[Settings]\nTicket =\n", encoding="utf-8")
    assert _codes(diagnose_r2_ini(tmp_path)) == ["R2_TICKET_EMPTY"]
    # upc_r2.ini wins: its Ticket is set, so only the shadowing is reported.
    (tmp_path / "upc_r2.ini").write_text("[Settings]\nTicket = abc\n", encoding="utf-8")
    assert _codes(diagnose_r2_ini(tmp_path)) == ["R2_INI_SHADOWED"]


def test_r2_achsavepath_needs_loader_support(tmp_path: Path) -> None:
    (tmp_path / "upc_r2.ini").write_text(
        "[Settings]\nAchSaveType = 1\nAchSavePath = %APPDATA%\\GSE Saves\\2369390\n", encoding="utf-8"
    )
    assert diagnose_r2_ini(tmp_path) == []  # no loader here: nothing to claim
    dll = tmp_path / "upc_r2_loader64.dll"
    dll.write_bytes(b"MZ old goldberg build")
    assert _codes(diagnose_r2_ini(tmp_path)) == ["R2_ACHSAVEPATH_UNSUPPORTED"]
    dll.write_bytes(b"MZ" + "AchSavePath".encode("utf-16-le"))
    assert diagnose_r2_ini(tmp_path) == []


def test_bundle_carries_flags_without_ticket_value_or_side_effects(tmp_path: Path) -> None:
    game = _proxied_game(tmp_path / "game", AW_INI, "upc_r2_loader64.dll", "uplay_r2_orig64.dll")
    (game / "upc_r2.ini").write_text("[Settings]\nTicket = SECRET-SESSION-TOKEN\n", encoding="utf-8")
    (game / "uplay_r2.ini").write_text("[Settings]\nTicket =\n", encoding="utf-8")
    before = {p.name: p.read_bytes() for p in game.iterdir()}
    (tmp_path / "gse").mkdir()
    (tmp_path / "gb").mkdir()
    out = export_diagnostic_bundle(
        tmp_path / "b.zip",
        game_dir=game,
        manifest_path=tmp_path / "none.json",
        gse_saves_root=tmp_path / "gse",
        goldberg_saves_root=tmp_path / "gb",
        ubisoft_config_paths=[],
    )
    with zipfile.ZipFile(out) as zf:
        everything = "".join(zf.read(n).decode("utf-8") for n in zf.namelist())
    assert "R2_INI_SHADOWED:" in everything
    assert "AW_NEXT_PROXY_ACTIVE:" in everything
    assert "SECRET-SESSION-TOKEN" not in everything
    assert {p.name: p.read_bytes() for p in game.iterdir()} == before


def test_upc_ini_files_are_listed_in_config_check(tmp_path: Path) -> None:
    (tmp_path / "upc_r2.ini").write_text("[Settings]\n", encoding="utf-8")
    present = check_config_files(tmp_path)
    assert present["upc_r2.ini"] is True and present["upc_r1.ini"] is False


@pytest.mark.parametrize("gen,arch", [("r1", "32"), ("r1", "64"), ("r2", "32"), ("r2", "64")])
def test_proxy_forwards_exports_reported_by_aw_next(gen: str, arch: str) -> None:
    needed = {
        "r1": (
            "UPLAY_GetInstallationError", "UPLAY_PRESENCE_SetRichPresenceLine",
            "UPLAY_PRESENCE_SetRichPresencePropertyInt32", "UPLAY_PRESENCE_SetRichPresencePropertyString",
            "UPLAY_SetLocale", "UPLAY_StartPlatform",
        ),
        "r2": (
            "UPC_CrossBootStatusGet", "UPC_CrossBootStatusListFree", "UPC_IsInOfflineMode",
            "UPC_LaunchAppParamListFree", "UPC_LaunchAppParamListGet", "UPC_OverlayBrowserUrlShow",
            "UPC_ProductAddonTrack", "UPC_StreamingTextEntryClose", "UPC_StreamingTextEntryOpen",
            "UPC_UserAccountCountryGet",
        ),
    }[gen]
    text = (NATIVE / f"uplay_{gen}_proxy{arch}.def").read_text(encoding="utf-8")
    names = re.findall(r"^\s+(\w+)", text, flags=re.M)
    assert len(names) == len(set(names)), "duplicate export"
    for name in needed:
        assert re.search(rf"^\s+{name} = uplay_{gen}_orig{arch}\.{name}\s*$", text, flags=re.M), name
