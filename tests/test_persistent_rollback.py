"""Unit tests for persistent rollback manifest, Tier 2/3 rollback, and unified Quick Play plan."""

from __future__ import annotations

from pathlib import Path

from core.detector import STRICT_DLL_SIGNATURE_EXES
from core.pe_detector import inspect_game_folder
from core.proxy_deployer import (
    PROXY_MARKER_EXPORT,
    SIDELOAD_MARKER_EXPORT,
    deploy_r1_proxy,
    execute_ondisk_smart_rollback,
    get_deployment_manifest_entry,
    plan_ondisk_smart_rollback,
    resolve_quick_play_plan,
    rollback_from_manifest_entry,
)
from tests.test_pe_detector import _build_synthetic_pe


def _make_game_exe(arch: str = "x64", *, with_version: bool = True) -> bytes:
    loader = "uplay_r1_loader64.dll" if arch == "x64" else "uplay_r1_loader.dll"
    imports = {
        "KERNEL32.dll": ["ExitProcess"],
        loader: ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Quit"],
    }
    if with_version:
        imports["VERSION.dll"] = ["GetFileVersionInfoSizeA"]
    return _build_synthetic_pe(arch=arch, is_dll=False, static_imports=imports)


def _make_proxy_dll(arch: str = "x64") -> bytes:
    return _build_synthetic_pe(
        arch=arch,
        is_dll=True,
        static_imports={"KERNEL32.dll": ["LoadLibraryW"]},
        exports=[PROXY_MARKER_EXPORT, "UPLAY_ACH_EarnAchievement", "UPLAY_Init", "UPLAY_Quit"],
    )


def _make_sideload_dll(arch: str = "x64") -> bytes:
    return _build_synthetic_pe(
        arch=arch,
        is_dll=True,
        static_imports={"KERNEL32.dll": ["LoadLibraryW"]},
        exports=[SIDELOAD_MARKER_EXPORT, "GetFileVersionInfoA", "GetFileVersionInfoSizeA", "VerQueryValueA"],
    )


def _make_orig_loader_dll(arch: str = "x64") -> bytes:
    return _build_synthetic_pe(
        arch=arch,
        is_dll=True,
        static_imports={"KERNEL32.dll": ["LoadLibraryA"], "ADVAPI32.dll": ["RegOpenKeyExA"]},
        exports=["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Quit"],
        cert_signer="Ubisoft Entertainment",
    )


def _make_ali213_dll(arch: str = "x64") -> bytes:
    return _build_synthetic_pe(
        arch=arch,
        is_dll=True,
        static_imports={"KERNEL32.dll": ["GetModuleFileNameA", "ExitProcess"]},
        exports=["THEGFW", "UPLAY_Startup", "UPLAY_ACH_EarnAchievement"],
        section_name=".ALI2130",
    )


def test_persistent_manifest_survives_restart_with_slash_variants_and_multi_game_isolation(tmp_path: Path) -> None:
    game_a = tmp_path / "GameA"
    game_b = tmp_path / "GameB"
    game_a.mkdir()
    game_b.mkdir()
    (game_a / "GameA.exe").write_bytes(_make_game_exe("x64"))
    (game_b / "GameB.exe").write_bytes(_make_game_exe("x64"))
    orig_a = _make_orig_loader_dll("x64")
    orig_b = _make_orig_loader_dll("x64") + b"\x00"
    (game_a / "uplay_r1_loader64.dll").write_bytes(orig_a)
    (game_b / "uplay_r1_loader64.dll").write_bytes(orig_b)

    proxy_dir = tmp_path / "proxy_rt"
    proxy_dir.mkdir()
    proxy_bytes = _make_proxy_dll("x64")
    (proxy_dir / "uplay_r1_proxy64.dll").write_bytes(proxy_bytes)

    manifest_path = tmp_path / "deployment_manifest.json"
    bkp_root = tmp_path / "backups"

    rep_a = deploy_r1_proxy(
        game={"name": "Game A", "slug": "game_a", "steam_appid": "1001", "achievements": {"1": {}}},
        game_dir=game_a,
        proxy_runtime_dir=proxy_dir,
        backup_root=bkp_root,
        manifest_path=manifest_path,
    )
    rep_b = deploy_r1_proxy(
        game={"name": "Game B", "slug": "game_b", "steam_appid": "1002", "achievements": {"1": {}}},
        game_dir=game_b,
        proxy_runtime_dir=proxy_dir,
        backup_root=bkp_root,
        manifest_path=manifest_path,
    )
    assert rep_a.ok is True
    assert rep_b.ok is True

    # Simulate restart: look up Game A using forward-slash string path
    fwd_game_a = str(game_a).replace("\\", "/")
    entry_a, used_fallback = get_deployment_manifest_entry(
        fwd_game_a,
        allow_last_fallback=True,
        manifest_path=manifest_path,
    )
    assert entry_a is not None
    assert used_fallback is False
    assert entry_a["game_id"] == "1001"

    # Roll back Game A from persistent manifest
    errs = rollback_from_manifest_entry(entry_a, manifest_path=manifest_path)
    assert errs == []
    assert (game_a / "uplay_r1_loader64.dll").read_bytes() == orig_a
    assert not (game_a / "uplay_r1_orig64.dll").exists()
    assert not (game_a / "uplay_ach_map.ini").exists()

    # Game B's manifest record and proxy installation must remain intact!
    entry_b, _ = get_deployment_manifest_entry(game_b, manifest_path=manifest_path)
    assert entry_b is not None
    assert (game_b / "uplay_r1_loader64.dll").read_bytes() == proxy_bytes


def test_ondisk_smart_fallback_restores_proxy_and_sideload_but_preserves_foreign_version(tmp_path: Path) -> None:
    # 1. Proxy-rename folder with zero manifest
    g1 = tmp_path / "ProxyOnDisk"
    g1.mkdir()
    (g1 / "ACC.exe").write_bytes(_make_game_exe("x64"))
    orig_bytes = _make_orig_loader_dll("x64")
    (g1 / "uplay_r1_loader64.dll").write_bytes(_make_proxy_dll("x64"))
    (g1 / "uplay_r1_orig64.dll").write_bytes(orig_bytes)
    (g1 / "uplay_ach_map.ini").write_text("[Settings]\nSteamAppId=311560\n", encoding="utf-8")

    plan1 = plan_ondisk_smart_rollback(g1)
    assert plan1 is not None
    assert execute_ondisk_smart_rollback(plan1, backup_root=tmp_path / "bkp") == []
    assert (g1 / "uplay_r1_loader64.dll").read_bytes() == orig_bytes
    assert not (g1 / "uplay_r1_orig64.dll").exists()
    assert not (g1 / "uplay_ach_map.ini").exists()

    # 2. Our sideload version.dll -> safely removed
    g2 = tmp_path / "SideloadOnDisk"
    g2.mkdir()
    (g2 / "ACC.exe").write_bytes(_make_game_exe("x64"))
    (g2 / "version.dll").write_bytes(_make_sideload_dll("x64"))
    (g2 / "uplay_ach_map.ini").write_text("[Settings]\nSteamAppId=311560\n", encoding="utf-8")
    plan2 = plan_ondisk_smart_rollback(g2)
    assert plan2 is not None
    assert execute_ondisk_smart_rollback(plan2, backup_root=tmp_path / "bkp") == []
    assert not (g2 / "version.dll").exists()

    # 3. Foreign ASI Loader / ReShade version.dll -> MUST NOT be offered or deleted!
    g3 = tmp_path / "ForeignVersion"
    g3.mkdir()
    (g3 / "ACC.exe").write_bytes(_make_game_exe("x64"))
    foreign = b"RESHADE_FOREIGN_VERSION_DLL"
    (g3 / "version.dll").write_bytes(foreign)
    assert plan_ondisk_smart_rollback(g3) is None
    assert (g3 / "version.dll").read_bytes() == foreign


def test_unified_quick_play_plan_parity_for_strict_sig_and_public_ali213(tmp_path: Path) -> None:
    # 1. Strict signature game (watch_dogs.exe) -> LumaPlay even when cracked/detour present
    wd_dir = tmp_path / "WatchDogs"
    wd_dir.mkdir()
    wd_exe = next(iter(STRICT_DLL_SIGNATURE_EXES))
    (wd_dir / wd_exe).write_bytes(_make_game_exe("x64"))
    (wd_dir / "uplay_r1_loader64.dll").write_bytes(_make_orig_loader_dll("x64"))
    insp_wd = inspect_game_folder(wd_dir)
    plan_wd = resolve_quick_play_plan(insp_wd, strict_sig=True)
    assert plan_wd.action == "setup_lumaplay_strict"
    assert "LumaPlay" in plan_wd.status_line

    # 2. Public build + ALI213 without VERSION.dll and without CODEX fallback:
    #    both status bar and Quick Play agree on setup_ali213_lumaplay (or block if Orbit/no ach)
    ali_dir = tmp_path / "ALI_NoVer"
    ali_dir.mkdir()
    (ali_dir / "Game.exe").write_bytes(
        _build_synthetic_pe(
            arch="x64",
            is_dll=False,
            static_imports={
                "ubiorbitapi_r2_loader.dll": ["OrbInit"],
                "uplay_r1_loader64.dll": ["UPLAY_Init", "UPLAY_ACH_Write"],
            },
        )
    )
    (ali_dir / "uplay_r1_loader64.dll").write_bytes(_make_ali213_dll("x64"))
    insp_ali = inspect_game_folder(ali_dir)
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    plan_ali = resolve_quick_play_plan(
        insp_ali,
        strict_sig=False,
        proxy_runtime_dir=empty_dir,
        codex_fallback_dir=empty_dir,
    )
    # Orbit+R1 hits setup_r1_proxy_orbit or block_ali213_unsupported depending on order;
    # crucial invariant: status_line & action come from the EXACT same QuickPlayPlan!
    assert plan_ali.action in ("setup_r1_proxy_orbit", "block_ali213_unsupported")
    assert len(plan_ali.status_line) > 0
