"""Unit tests for ALI213 emulator detection, proxy-renaming guards, and post-launch monitor."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import List, Optional

import pytest

from core.file_deployer import FileDeployer
from core.pe_detector import (
    DLL_STATUS_CLEAN_ORIGINAL,
    DLL_STATUS_CRACK_MODIFIED,
    can_sideload_version_iat_hook,
    inspect_game_folder,
    inspect_loader_dll,
    is_ali213_emulator_dll,
)
from core.proxy_deployer import (
    PROXY_MARKER_EXPORT,
    SIDELOAD_MARKER_EXPORT,
    deploy_r1_proxy,
    find_compatible_codex_fallback,
    is_universal_sideload_dll,
    parse_proxy_log,
    rollback_r1_proxy,
)
from main import detect_ali213_in_game_dir, monitor_proxy_launch_process, snapshot_proxy_log_state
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
        exports=[PROXY_MARKER_EXPORT, "UPLAY_ACH_EarnAchievement", "UPLAY_Init", "UPLAY_Quit", "UPLAY_Startup"],
        section_name=".rdata",
    )


def _make_sideload_dll(arch: str = "x64") -> bytes:
    return _build_synthetic_pe(
        arch=arch,
        is_dll=True,
        static_imports={"KERNEL32.dll": ["LoadLibraryW"]},
        exports=[SIDELOAD_MARKER_EXPORT, "GetFileVersionInfoA", "GetFileVersionInfoSizeA", "VerQueryValueA"],
        section_name=".rdata",
    )


def _make_game_exe_with_version_dll(arch: str = "x64") -> bytes:
    loader = "uplay_r1_loader64.dll" if arch == "x64" else "uplay_r1_loader.dll"
    return _build_synthetic_pe(
        arch=arch,
        is_dll=False,
        static_imports={
            "KERNEL32.dll": ["ExitProcess"],
            "VERSION.dll": ["GetFileVersionInfoSizeA", "GetFileVersionInfoA", "VerQueryValueA"],
            loader: ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Quit"],
        },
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


def test_can_sideload_version_iat_hook_checks_version_dll_and_ach_imports(tmp_path: Path) -> None:
    ok_exe = tmp_path / "ACC_ok.exe"
    ok_exe.write_bytes(_make_game_exe_with_version_dll("x64"))
    ok, matched = can_sideload_version_iat_hook(ok_exe)
    assert ok is True
    assert matched == ["UPLAY_ACH_EarnAchievement"]

    no_ver_exe = tmp_path / "ACC_nover.exe"
    no_ver_exe.write_bytes(_make_game_exe("x64"))
    ok2, reasons2 = can_sideload_version_iat_hook(no_ver_exe)
    assert ok2 is False
    assert any("VERSION.dll" in r for r in reasons2)

    no_ach_exe = tmp_path / "ACC_noach.exe"
    no_ach_exe.write_bytes(
        _build_synthetic_pe(
            arch="x64",
            is_dll=False,
            static_imports={
                "VERSION.dll": ["GetFileVersionInfoSizeA"],
                "uplay_r1_loader64.dll": ["UPLAY_Startup", "UPLAY_Quit"],
            },
        )
    )
    ok3, reasons3 = can_sideload_version_iat_hook(no_ach_exe)
    assert ok3 is False
    assert any("UPLAY_ACH_" in r for r in reasons3)


def test_ali213_deploys_version_dll_sideload_leaving_ali213_untouched_and_rollback(tmp_path: Path) -> None:
    game_dir = tmp_path / "ACRogue_ALI213_Sideload"
    game_dir.mkdir()
    (game_dir / "ACC.exe").write_bytes(_make_game_exe_with_version_dll("x64"))
    ali_bytes = _make_ali213_dll_by_section("x64")
    ubi_bytes = _make_clean_loader_dll("x64")
    ali_ini_text = "[Settings]\nPlayerName=FitGirl\n"

    loader_p = game_dir / "uplay_r1_loader64.dll"
    ubi_p = game_dir / "uplay_r1_loader64.ubi"
    ali_ini_p = game_dir / "ALI213.ini"
    loader_p.write_bytes(ali_bytes)
    ubi_p.write_bytes(ubi_bytes)
    ali_ini_p.write_text(ali_ini_text, encoding="utf-8")

    proxy_dir = tmp_path / "proxy_runtime"
    proxy_dir.mkdir()
    (proxy_dir / "uplay_r1_proxy64.dll").write_bytes(_make_proxy_dll("x64"))
    sideload_bytes = _make_sideload_dll("x64")
    (proxy_dir / "uplay_r1_sideload64.dll").write_bytes(sideload_bytes)

    game = {"name": "Assassin's Creed Rogue", "slug": "ac_rogue", "steam_appid": "311560", "achievements": {"9": {}}}
    logs: List[str] = []
    report = deploy_r1_proxy(
        game=game,
        game_dir=game_dir,
        proxy_runtime_dir=proxy_dir,
        backup_root=tmp_path / "backups",
        on_log=logs.append,
    )

    assert report.ok is True
    assert report.deployment_mode == "sideload_version_iat"
    assert (game_dir / "version.dll").read_bytes() == sideload_bytes
    assert is_universal_sideload_dll(game_dir / "version.dll") is True
    assert (game_dir / "uplay_ach_map.ini").is_file()
    # Critical invariant: ALI213 files were NOT renamed or touched!
    assert not (game_dir / "uplay_r1_orig64.dll").exists()
    assert loader_p.read_bytes() == ali_bytes
    assert ubi_p.read_bytes() == ubi_bytes
    assert ali_ini_p.read_text(encoding="utf-8") == ali_ini_text

    # Re-running Setup skips identical SHA-256 overwrite and preserves clean rollback
    report2 = deploy_r1_proxy(
        game=game,
        game_dir=game_dir,
        proxy_runtime_dir=proxy_dir,
        backup_root=tmp_path / "backups",
        on_log=logs.append,
    )
    assert report2.ok is True
    assert any("already up to date" in w for w in report2.warnings)

    rb_errors = rollback_r1_proxy(report2, on_log=logs.append)
    assert rb_errors == []
    assert not (game_dir / "version.dll").exists()
    assert not (game_dir / "uplay_ach_map.ini").exists()
    assert loader_p.read_bytes() == ali_bytes
    assert ubi_p.read_bytes() == ubi_bytes
    assert ali_ini_p.read_text(encoding="utf-8") == ali_ini_text


def test_ali213_sideload_backs_up_and_restores_foreign_version_dll(tmp_path: Path) -> None:
    game_dir = tmp_path / "ACRogue_ForeignVersion"
    game_dir.mkdir()
    (game_dir / "ACC.exe").write_bytes(_make_game_exe_with_version_dll("x64"))
    (game_dir / "uplay_r1_loader64.dll").write_bytes(_make_ali213_dll_by_export("x64"))
    foreign_ver = b"FOREIGN_ASI_LOADER_VERSION_DLL"
    (game_dir / "version.dll").write_bytes(foreign_ver)

    proxy_dir = tmp_path / "proxy_runtime"
    proxy_dir.mkdir()
    (proxy_dir / "uplay_r1_proxy64.dll").write_bytes(_make_proxy_dll("x64"))
    sideload_bytes = _make_sideload_dll("x64")
    (proxy_dir / "uplay_r1_sideload64.dll").write_bytes(sideload_bytes)

    game = {"name": "Assassin's Creed Rogue", "slug": "ac_rogue", "steam_appid": "311560", "achievements": {"1": {}}}
    report = deploy_r1_proxy(
        game=game,
        game_dir=game_dir,
        proxy_runtime_dir=proxy_dir,
        backup_root=tmp_path / "backups",
    )
    assert report.ok is True
    assert (game_dir / "version.dll").read_bytes() == sideload_bytes

    rb_errors = rollback_r1_proxy(report)
    assert rb_errors == []
    assert (game_dir / "version.dll").read_bytes() == foreign_ver


def _find_mingw64_gpp() -> Path | None:
    import shutil

    msys_root = os.environ.get("MSYS2_ROOT", "").strip()
    candidates: list[Path] = []
    if msys_root:
        candidates.extend(
            [
                Path(msys_root) / "ucrt64" / "bin" / "g++.exe",
                Path(msys_root) / "mingw64" / "bin" / "g++.exe",
            ]
        )
    candidates.extend([Path(r"C:\msys64\ucrt64\bin\g++.exe"), Path(r"C:\msys64\mingw64\bin\g++.exe")])
    for cand in candidates:
        if cand.is_file():
            return cand
    which_x64 = shutil.which("x86_64-w64-mingw32-g++")
    if which_x64 and Path(which_x64).is_file():
        return Path(which_x64)
    return None


def test_native_sideload64_iat_hook_intercepts_achievement_and_forwards_version_api(tmp_path: Path) -> None:
    gpp64 = _find_mingw64_gpp()
    repo_root = Path(__file__).resolve().parents[1]
    sideload64 = repo_root / "runtime" / "proxy" / "uplay_r1_sideload64.dll"
    require_native = os.environ.get("REQUIRE_NATIVE_TESTS", "").strip().lower() in ("1", "true", "yes")
    if os.name != "nt" or gpp64 is None or not sideload64.is_file():
        msg = "Windows MSYS2 UCRT64 + compiled uplay_r1_sideload64.dll required for native IAT hook test."
        if require_native:
            pytest.fail(f"REQUIRE_NATIVE_TESTS=1: {msg}")
        pytest.skip(msg)
    assert gpp64 is not None

    work = tmp_path / "native_iat"
    work.mkdir()
    gse_custom = tmp_path / "custom_gse"
    gse_custom.mkdir()

    # 1. Mock ALI213-like uplay_r1_loader64.dll that REFUSES to run unless its own filename is uplay_r1_loader64.dll!
    mock_loader_cpp = work / "mock_loader.cpp"
    mock_loader_cpp.write_text(
        """
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstring>

static int g_earnedCount = 0;

extern "C" {
__declspec(dllexport) int __cdecl UPLAY_Startup(unsigned int id, unsigned int ver, const char* lang) {
    (void)ver; (void)lang;
    return (id == 895) ? 0 : 3;
}
__declspec(dllexport) int __cdecl UPLAY_ACH_EarnAchievement(unsigned int achId, void* ov) {
    (void)ov;
    if (achId == 9) ++g_earnedCount;
    return 1;
}
__declspec(dllexport) int __cdecl UPLAY_Quit() {
    return g_earnedCount;
}
}

BOOL APIENTRY DllMain(HMODULE hMod, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        char path[MAX_PATH] = {0};
        GetModuleFileNameA(hMod, path, MAX_PATH);
        const char* slash = strrchr(path, '\\\\');
        const char* base = slash ? (slash + 1) : path;
        if (_stricmp(base, "uplay_r1_loader64.dll") != 0) {
            ExitProcess(99);
        }
    }
    return TRUE;
}
""",
        encoding="utf-8",
    )

    host_cpp = work / "host_game.cpp"
    host_cpp.write_text(
        """
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

extern "C" {
DWORD WINAPI GetFileVersionInfoSizeW(LPCWSTR lptstrFilename, LPDWORD lpdwHandle);
__declspec(dllimport) int __cdecl UPLAY_Startup(unsigned int id, unsigned int ver, const char* lang);
__declspec(dllimport) int __cdecl UPLAY_ACH_EarnAchievement(unsigned int achId, void* ov);
__declspec(dllimport) int __cdecl UPLAY_Quit();
}

int main() {
    // Verify forwarded system version.dll export works (also triggers synchronous Pass 0 IAT hook!)
    DWORD dummy = 0;
    DWORD verSz = GetFileVersionInfoSizeW(L"C:\\\\Windows\\\\System32\\\\kernel32.dll", &dummy);
    if (verSz == 0) return 10;

    // Also wait boundedly up to 2s for debug log under Windows Defender cold-scan jitter
    for (int i = 0; i < 80; ++i) {
        if (GetFileAttributesW(L"uplay_ach_debug.log") != INVALID_FILE_ATTRIBUTES) break;
        Sleep(25);
    }

    if (UPLAY_Startup(895, 1, "en-US") != 0) return 11;
    if (UPLAY_ACH_EarnAchievement(9, nullptr) != 1) return 12;
    int forwardedCount = UPLAY_Quit();
    if (forwardedCount != 1) return 13;
    return 0;
}
""",
        encoding="utf-8",
    )

    env = os.environ.copy()
    env["PATH"] = f"{gpp64.parent};{env.get('PATH', '')}"

    loader_dll = work / "uplay_r1_loader64.dll"
    implib = work / "libuplay_r1_loader64.a"
    subprocess.run(
        [
            str(gpp64),
            "-shared",
            "-O2",
            "-static",
            "-static-libgcc",
            "-static-libstdc++",
            str(mock_loader_cpp),
            "-o",
            str(loader_dll),
            f"-Wl,--out-implib,{implib}",
        ],
        env=env,
        check=True,
    )

    host_exe = work / "ACC.exe"
    subprocess.run(
        [
            str(gpp64),
            "-O2",
            "-static",
            "-static-libgcc",
            "-static-libstdc++",
            str(host_cpp),
            str(implib),
            "-lversion",
            "-o",
            str(host_exe),
        ],
        env=env,
        check=True,
    )

    shutil.copy2(sideload64, work / "version.dll")
    (work / "uplay_ach_map.ini").write_text(
        f"[Settings]\nSteamAppId = 311560\nKeyPrefix = ACRogue_Ach_\nWriteGSE = 0\nWriteGoldberg = 0\n"
        f"CustomJsonDir = {gse_custom}\nDebugLog = 1\n\n[Map]\n9 = ACRogue_Ach_9\n",
        encoding="utf-8",
    )

    loader_before = loader_dll.read_bytes()
    proc = subprocess.run([str(host_exe)], cwd=str(work), timeout=10)
    assert proc.returncode == 0
    assert loader_dll.read_bytes() == loader_before

    ach_json = gse_custom / "achievements.json"
    assert ach_json.is_file()
    payload = json.loads(ach_json.read_text(encoding="utf-8"))
    assert payload["ACRogue_Ach_9"]["earned"] is True

    dbg_log = work / "uplay_ach_debug.log"
    assert dbg_log.is_file()
    log_text = dbg_log.read_text(encoding="utf-8")
    assert "Mode=SIDELOAD_IAT(ACC.exe)" in log_text
    assert "IAT Hook pass [" in log_text and "on ACC.exe" in log_text
    assert "UPLAY_ACH_EarnAchievement -> RawID=9 | MappedID=9 -> Key=ACRogue_Ach_9" in log_text

    parsed = parse_proxy_log(dbg_log)
    assert parsed.healthy is True
    assert parsed.self_dll is not None and parsed.self_dll.lower() == "version.dll"
    assert parsed.orig_dll == "uplay_r1_loader64.dll"
    assert "ACRogue_Ach_9 (RawID=9)" in parsed.unlocked_keys


def test_ali213_sideload_foreign_version_dll_emits_explicit_warning_in_report_and_log(tmp_path: Path) -> None:
    game_dir = tmp_path / "ACRogue_ForeignWarn"
    game_dir.mkdir()
    (game_dir / "ACC.exe").write_bytes(_make_game_exe_with_version_dll("x64"))
    (game_dir / "uplay_r1_loader64.dll").write_bytes(_make_ali213_dll_by_section("x64"))
    (game_dir / "version.dll").write_bytes(b"THIRD_PARTY_RESHADE_OR_ASI_LOADER")

    proxy_dir = tmp_path / "proxy_runtime"
    proxy_dir.mkdir()
    (proxy_dir / "uplay_r1_proxy64.dll").write_bytes(_make_proxy_dll("x64"))
    (proxy_dir / "uplay_r1_sideload64.dll").write_bytes(_make_sideload_dll("x64"))

    game = {"name": "Assassin's Creed Rogue", "slug": "ac_rogue", "steam_appid": "311560", "achievements": {"1": {}}}
    logs: List[str] = []
    report = deploy_r1_proxy(
        game=game,
        game_dir=game_dir,
        proxy_runtime_dir=proxy_dir,
        backup_root=tmp_path / "backups",
        on_log=logs.append,
    )

    assert report.ok is True
    assert report.deployment_mode == "sideload_version_iat"
    assert any("foreign 'version.dll'" in w and "disabled" in w and "System32" in w and "Rollback" in w for w in report.warnings)
    assert any("WARNING:" in ln and "foreign 'version.dll'" in ln and "disabled" in ln for ln in logs)


def test_monitor_proxy_launch_warns_when_preexisting_log_unchanged_after_early_exit(tmp_path: Path) -> None:
    log_path = tmp_path / "uplay_ach_debug.log"
    log_path.write_text("[x64] Stale log from previous session\n", encoding="utf-8")
    pre_state = snapshot_proxy_log_state(tmp_path)
    assert pre_state[0] is True

    # Case 1: Early exit with stale (unchanged mtime_ns and size) log -> MUST warn
    logs_stale: List[str] = []
    code_stale = monitor_proxy_launch_process(
        _FakeProcess([None, 1]),
        tmp_path / "ACC.exe",
        tmp_path,
        logs_stale.append,
        timeout_seconds=1.0,
        poll_interval=0.02,
        pre_launch_log_state=pre_state,
    )
    assert code_stale == 1
    assert len(logs_stale) == 1
    assert "exit code 1" in logs_stale[0]
    assert "without updating pre-existing" in logs_stale[0]

    # Case 2: Log grows (new session wrote entries) before early exit -> NO warning
    log_path.write_text(
        "[x64] Stale log from previous session\n[x64] DLL loaded: Self=VERSION.dll\n",
        encoding="utf-8",
    )
    logs_updated: List[str] = []
    code_updated = monitor_proxy_launch_process(
        _FakeProcess([0]),
        tmp_path / "ACC.exe",
        tmp_path,
        logs_updated.append,
        timeout_seconds=1.0,
        poll_interval=0.02,
        pre_launch_log_state=pre_state,
    )
    assert code_updated == 0
    assert logs_updated == []
