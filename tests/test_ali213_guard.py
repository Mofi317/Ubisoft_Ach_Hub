"""Unit tests for ALI213 emulator detection, proxy-renaming guards, and post-launch monitor."""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional

from core.file_deployer import FileDeployer
from core.pe_detector import (
    DLL_STATUS_CLEAN_ORIGINAL,
    DLL_STATUS_CRACK_MODIFIED,
    inspect_game_folder,
    inspect_loader_dll,
    is_ali213_emulator_dll,
)
from core.proxy_deployer import (
    PROXY_MARKER_EXPORT,
    deploy_r1_proxy,
    find_compatible_codex_fallback,
    rollback_r1_proxy,
)
from main import detect_ali213_in_game_dir, monitor_proxy_launch_process
from tests.test_pe_detector import _build_synthetic_pe


def _make_ali213_dll_by_section(arch: str = "x64") -> bytes:
    return _build_synthetic_pe(
        arch=arch,
        is_dll=True,
        static_imports={"KERNEL32.dll": ["GetModuleFileNameA", "ExitProcess"], "USER32.dll": ["MessageBoxW"]},
        exports=["UPLAY_Startup", "UPLAY_ACH_EarnAchievement"],
        section_name=".ALI2130",
    )


def _make_ali213_dll_by_export(arch: str = "x64") -> bytes:
    return _build_synthetic_pe(
        arch=arch,
        is_dll=True,
        static_imports={"KERNEL32.dll": ["GetModuleFileNameA", "ExitProcess"], "ADVAPI32.dll": ["RegCreateKeyExA"]},
        exports=["THEGFW", "UPLAY_Startup", "UPLAY_ACH_EarnAchievement"],
        section_name=".rdata",
    )


def _make_clean_loader_dll(arch: str = "x64") -> bytes:
    return _build_synthetic_pe(
        arch=arch,
        is_dll=True,
        static_imports={"KERNEL32.dll": ["LoadLibraryA"], "ADVAPI32.dll": ["RegOpenKeyExA"]},
        exports=["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Quit"],
        cert_signer="Ubisoft Entertainment",
        section_name=".rdata",
    )


def _make_proxy_dll(arch: str = "x64") -> bytes:
    return _build_synthetic_pe(
        arch=arch,
        is_dll=True,
        static_imports={"KERNEL32.dll": ["LoadLibraryW"]},
        exports=[PROXY_MARKER_EXPORT, "UPLAY_ACH_EarnAchievement", "UPLAY_Init", "UPLAY_Quit"],
        section_name=".rdata",
    )


def _make_game_exe(arch: str = "x64") -> bytes:
    loader = "uplay_r1_loader64.dll" if arch == "x64" else "uplay_r1_loader.dll"
    return _build_synthetic_pe(
        arch=arch,
        is_dll=False,
        static_imports={
            "KERNEL32.dll": ["ExitProcess"],
            loader: ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Quit"],
        },
    )


def test_pe_detector_detects_ali213_by_section(tmp_path: Path) -> None:
    dll = tmp_path / "uplay_r1_loader64.dll"
    dll.write_bytes(_make_ali213_dll_by_section("x64"))

    detected, hits = is_ali213_emulator_dll(dll)
    assert detected is True
    assert any(".ALI2130" in h for h in hits)

    insp = inspect_loader_dll(dll)
    assert insp.status == DLL_STATUS_CRACK_MODIFIED
    assert insp.is_clean_original is False
    assert insp.is_ali213_emulator is True
    assert any("ALI213" in r for r in insp.reasons)


def test_pe_detector_detects_ali213_by_thegfw_export(tmp_path: Path) -> None:
    dll = tmp_path / "uplay_r1_loader64.dll"
    dll.write_bytes(_make_ali213_dll_by_export("x64"))

    detected, hits = is_ali213_emulator_dll(dll)
    assert detected is True
    assert any("THEGFW" in h for h in hits)

    insp = inspect_loader_dll(dll)
    assert insp.status == DLL_STATUS_CRACK_MODIFIED
    assert insp.is_ali213_emulator is True


def test_pe_detector_clean_loader_not_flagged_ali213(tmp_path: Path) -> None:
    dll = tmp_path / "uplay_r1_loader64.dll"
    dll.write_bytes(_make_clean_loader_dll("x64"))

    detected, hits = is_ali213_emulator_dll(dll)
    assert detected is False
    assert hits == []

    insp = inspect_loader_dll(dll)
    assert insp.status == DLL_STATUS_CLEAN_ORIGINAL
    assert insp.is_clean_original is True
    assert insp.is_ali213_emulator is False


def test_file_deployer_blocks_renaming_ali213_to_proxy_orig(tmp_path: Path) -> None:
    src = tmp_path / "uplay_r1_loader64.dll"
    dst64 = tmp_path / "uplay_r1_orig64.dll"
    dst32 = tmp_path / "uplay_r1_orig32.dll"
    src.write_bytes(_make_ali213_dll_by_section("x64"))

    deployer = FileDeployer(backup_root=tmp_path / "backups", enforce_restrictions=False)

    res64 = deployer.deploy_file(src, dst64, mode="copy", confirmed=True)
    assert res64.status == "failed"
    assert "ALI213" in res64.message
    assert not dst64.exists()

    src32 = tmp_path / "uplay_r1_loader.dll"
    src32.write_bytes(_make_ali213_dll_by_export("x86"))
    res32 = deployer.deploy_file(src32, dst32, mode="copy", confirmed=True)
    assert res32.status == "failed"
    assert "ALI213" in res32.message
    assert not dst32.exists()


def test_proxy_deployer_refuses_wrapping_ali213_loader(tmp_path: Path) -> None:
    game_dir = tmp_path / "ACRogue"
    game_dir.mkdir()
    (game_dir / "ACC.exe").write_bytes(_make_game_exe("x64"))
    ali_bytes = _make_ali213_dll_by_section("x64")
    target_loader = game_dir / "uplay_r1_loader64.dll"
    target_loader.write_bytes(ali_bytes)

    proxy_dir = tmp_path / "proxy_runtime"
    proxy_dir.mkdir()
    (proxy_dir / "uplay_r1_proxy64.dll").write_bytes(_make_proxy_dll("x64"))

    game = {"name": "Assassin's Creed Rogue", "slug": "ac_rogue", "steam_appid": "311560", "achievements": {"1": {}}}
    logs: List[str] = []
    report = deploy_r1_proxy(
        game=game,
        game_dir=game_dir,
        proxy_runtime_dir=proxy_dir,
        backup_root=tmp_path / "backups",
        on_log=logs.append,
    )

    assert report.ok is False
    assert any("ALI213" in err and "LumaPlay" in err for err in report.errors)
    assert not (game_dir / "uplay_r1_orig64.dll").exists()
    assert target_loader.read_bytes() == ali_bytes


def test_proxy_deployer_refuses_existing_proxy_with_ali213_orig(tmp_path: Path) -> None:
    game_dir = tmp_path / "ACRogue_Wrapped"
    game_dir.mkdir()
    (game_dir / "ACC.exe").write_bytes(_make_game_exe("x64"))
    (game_dir / "uplay_r1_loader64.dll").write_bytes(_make_proxy_dll("x64"))
    (game_dir / "uplay_r1_orig64.dll").write_bytes(_make_ali213_dll_by_export("x64"))

    proxy_dir = tmp_path / "proxy_runtime"
    proxy_dir.mkdir()
    (proxy_dir / "uplay_r1_proxy64.dll").write_bytes(_make_proxy_dll("x64"))

    game = {"name": "Assassin's Creed Rogue", "slug": "ac_rogue", "steam_appid": "311560", "achievements": {"1": {}}}
    report = deploy_r1_proxy(
        game=game,
        game_dir=game_dir,
        proxy_runtime_dir=proxy_dir,
        backup_root=tmp_path / "backups",
    )

    assert report.ok is False
    assert any("ALI213" in err and "Rollback" in err for err in report.errors)


def test_detect_ali213_in_game_dir_finds_loader_or_orig(tmp_path: Path) -> None:
    game_dir = tmp_path / "GameALI"
    game_dir.mkdir()
    (game_dir / "ACC.exe").write_bytes(_make_game_exe("x64"))
    (game_dir / "uplay_r1_loader64.dll").write_bytes(_make_ali213_dll_by_section("x64"))

    insp = inspect_game_folder(game_dir)
    hit = detect_ali213_in_game_dir(insp, game_dir)
    assert hit is not None
    assert hit[0] == "uplay_r1_loader64.dll"

    # Also detects ALI213 already renamed to uplay_r1_orig64.dll behind proxy
    (game_dir / "uplay_r1_loader64.dll").write_bytes(_make_proxy_dll("x64"))
    (game_dir / "uplay_r1_orig64.dll").write_bytes(_make_ali213_dll_by_export("x64"))
    insp2 = inspect_game_folder(game_dir)
    hit2 = detect_ali213_in_game_dir(insp2, game_dir)
    assert hit2 is not None
    assert hit2[0] == "uplay_r1_orig64.dll"


class _FakeProcess:
    def __init__(self, polls: List[Optional[int]]) -> None:
        self._polls = list(polls)
        self._idx = 0

    def poll(self) -> Optional[int]:
        if self._idx < len(self._polls):
            val = self._polls[self._idx]
            self._idx += 1
            return val
        return self._polls[-1] if self._polls else None


def test_monitor_proxy_launch_warns_on_early_exit_without_log(tmp_path: Path) -> None:
    logs: List[str] = []
    proc = _FakeProcess([None, 1])
    code = monitor_proxy_launch_process(
        proc,
        tmp_path / "ACC.exe",
        tmp_path,
        logs.append,
        timeout_seconds=1.0,
        poll_interval=0.02,
    )
    assert code == 1
    assert len(logs) == 1
    assert "exit code 1" in logs[0]
    assert "uplay_ach_debug.log" in logs[0]


def test_monitor_proxy_launch_silent_when_log_exists_or_running(tmp_path: Path) -> None:
    # Case 1: exits early, but uplay_ach_debug.log was created -> no warning
    (tmp_path / "uplay_ach_debug.log").write_text("[x64] DLL loaded\n", encoding="utf-8")
    logs1: List[str] = []
    code1 = monitor_proxy_launch_process(
        _FakeProcess([0]),
        tmp_path / "ACC.exe",
        tmp_path,
        logs1.append,
        timeout_seconds=0.5,
        poll_interval=0.02,
    )
    assert code1 == 0
    assert logs1 == []

    # Case 2: still running past timeout without log -> no warning
    (tmp_path / "uplay_ach_debug.log").unlink()
    logs2: List[str] = []
    code2 = monitor_proxy_launch_process(
        _FakeProcess([None]),
        tmp_path / "ACC.exe",
        tmp_path,
        logs2.append,
        timeout_seconds=0.06,
        poll_interval=0.02,
    )
    assert code2 is None
    assert logs2 == []


def test_codex_fallback_deploys_behind_proxy_and_rollback_restores_ali213(tmp_path: Path) -> None:
    game_dir = tmp_path / "ACRogue_CodexFB"
    game_dir.mkdir()
    (game_dir / "ACC.exe").write_bytes(_make_game_exe("x64"))
    ali_bytes = _make_ali213_dll_by_section("x64")
    target_loader = game_dir / "uplay_r1_loader64.dll"
    target_loader.write_bytes(ali_bytes)

    proxy_dir = tmp_path / "proxy_runtime"
    proxy_dir.mkdir()
    proxy_bytes = _make_proxy_dll("x64")
    (proxy_dir / "uplay_r1_proxy64.dll").write_bytes(proxy_bytes)

    fb_dir = tmp_path / "codex_fallback"
    (fb_dir / "x64").mkdir(parents=True)
    codex_bytes = _make_clean_loader_dll("x64")
    (fb_dir / "x64" / "uplay_r1_loader64.dll").write_bytes(codex_bytes)
    (fb_dir / "x64" / "codex.ini").write_text("[global]\nprefix=AssassinsCreedRogue\n", encoding="utf-8")

    # Verify helper finds compatible CODEX fallback
    found = find_compatible_codex_fallback(
        "x64",
        ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Quit"],
        fallback_root=fb_dir,
    )
    assert found is not None
    assert found[0].name == "uplay_r1_loader64.dll"
    assert found[1] is not None and found[1].name == "codex.ini"

    game = {"name": "Assassin's Creed Rogue", "slug": "ac_rogue", "steam_appid": "311560", "achievements": {"1": {}}}
    logs: List[str] = []
    report = deploy_r1_proxy(
        game=game,
        game_dir=game_dir,
        proxy_runtime_dir=proxy_dir,
        codex_fallback_dir=fb_dir,
        backup_root=tmp_path / "backups",
        on_log=logs.append,
    )

    assert report.ok is True
    assert target_loader.read_bytes() == proxy_bytes
    assert (game_dir / "uplay_r1_orig64.dll").read_bytes() == codex_bytes
    assert (game_dir / "codex.ini").is_file()
    assert any("CODEX fallback" in w for w in report.warnings)

    # Rollback must restore the original ALI213 DLL and remove proxy-created files
    rb_errors = rollback_r1_proxy(report, on_log=logs.append)
    assert rb_errors == []
    assert target_loader.read_bytes() == ali_bytes
    assert not (game_dir / "uplay_r1_orig64.dll").exists()
    assert not (game_dir / "codex.ini").exists()
    assert not (game_dir / "uplay_ach_map.ini").exists()


def test_codex_fallback_absent_keeps_ali213_blocked_in_public_mode(tmp_path: Path) -> None:
    game_dir = tmp_path / "ACRogue_Public"
    game_dir.mkdir()
    (game_dir / "ACC.exe").write_bytes(_make_game_exe("x64"))
    ali_bytes = _make_ali213_dll_by_section("x64")
    (game_dir / "uplay_r1_loader64.dll").write_bytes(ali_bytes)

    proxy_dir = tmp_path / "proxy_runtime"
    proxy_dir.mkdir()
    (proxy_dir / "uplay_r1_proxy64.dll").write_bytes(_make_proxy_dll("x64"))

    empty_fb = tmp_path / "empty_codex_fallback"
    empty_fb.mkdir()

    game = {"name": "Assassin's Creed Rogue", "slug": "ac_rogue", "steam_appid": "311560", "achievements": {"1": {}}}
    report = deploy_r1_proxy(
        game=game,
        game_dir=game_dir,
        proxy_runtime_dir=proxy_dir,
        codex_fallback_dir=empty_fb,
        backup_root=tmp_path / "backups",
    )

    assert report.ok is False
    assert any("ALI213" in err for err in report.errors)
    assert (game_dir / "uplay_r1_loader64.dll").read_bytes() == ali_bytes
