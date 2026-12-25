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
    load_deployment_manifest,
    plan_ondisk_smart_rollback,
    record_deployment_in_manifest,
    resolve_quick_play_plan,
    resolve_rollback_target,
    rollback_from_manifest_entry,
    save_deployment_manifest,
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
        exports=[PROXY_MARKER_EXPORT, "UPLAY_ACH_EarnAchievement", "UPLAY_Init", "UPLAY_Quit", "UPLAY_Startup"],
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
    errs = rollback_from_manifest_entry(
        entry_a,
        manifest_path=manifest_path,
        allowed_backup_root=bkp_root,
    )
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

    # 2. Our sideload version.dll -> safely removed with explicit foreign version.dll honesty notice
    g2 = tmp_path / "SideloadOnDisk"
    g2.mkdir()
    (g2 / "ACC.exe").write_bytes(_make_game_exe("x64"))
    (g2 / "version.dll").write_bytes(_make_sideload_dll("x64"))
    (g2 / "uplay_ach_map.ini").write_text("[Settings]\nSteamAppId=311560\n", encoding="utf-8")
    plan2 = plan_ondisk_smart_rollback(g2)
    assert plan2 is not None
    assert plan2.has_sideload_version is True
    assert any("deploy_backups/r1_proxy" in d and "NOT" in d for d in plan2.descriptions)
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
    # ALI213 runs BEFORE Orbit/detour branches so status bar matches deploy_r1_proxy() and blocks
    assert plan_ali.action == "block_ali213_unsupported"
    assert "ALI213" in plan_ali.status_line

    # 3. ALI213 + side-loaded detour + VERSION.dll + sideload64.dll -> chooses setup_ali213_sideload (not Light Proxy)
    ali_detour = tmp_path / "ALI_Detour"
    ali_detour.mkdir()
    (ali_detour / "ACC.exe").write_bytes(
        _build_synthetic_pe(
            arch="x64",
            is_dll=False,
            static_imports={
                "VERSION.dll": ["GetFileVersionInfoSizeW"],
                "bink2w64.dll": ["BinkOpen"],
                "uplay_r1_loader64.dll": ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Quit"],
            },
        )
    )
    (ali_detour / "bink2w64.dll").write_bytes(
        _build_synthetic_pe(
            arch="x64",
            is_dll=True,
            static_imports={"KERNEL32.dll": ["LoadLibraryA"]},
            exports=["?CODEX@@YAXXZ", "BinkOpen"],
        )
    )
    (ali_detour / "uplay_r1_loader64.dll").write_bytes(_make_ali213_dll("x64"))
    rt_proxy = tmp_path / "rt_proxy"
    rt_proxy.mkdir()
    (rt_proxy / "uplay_r1_sideload64.dll").write_bytes(_make_sideload_dll("x64"))
    insp_ali_detour = inspect_game_folder(ali_detour)
    assert insp_ali_detour.side_loaded_detours
    plan_ali_detour = resolve_quick_play_plan(
        insp_ali_detour,
        strict_sig=False,
        proxy_runtime_dir=rt_proxy,
        codex_fallback_dir=empty_dir,
    )
    assert plan_ali_detour.action == "setup_ali213_sideload"


def test_manifest_rollback_blocks_path_traversal_out_of_root_backup_and_tampered_paths(tmp_path: Path) -> None:
    game_dir = tmp_path / "SafeGame"
    game_dir.mkdir()
    inside_ini = game_dir / "uplay_ach_map.ini"
    inside_ini.write_text("[Settings]\nSteamAppId=1001\n", encoding="utf-8")

    outside_rel = tmp_path / "outside.txt"
    outside_abs = tmp_path / "outside_abs.txt"
    outside_loader = tmp_path / "outside_loader.dll"
    outside_restore = tmp_path / "outside_restore.dll"
    for p in (outside_rel, outside_abs, outside_loader, outside_restore):
        p.write_text("DO_NOT_TOUCH", encoding="utf-8")

    safe_bkp_root = tmp_path / "safe_backups"
    safe_bkp_root.mkdir()
    evil_bkp_root = tmp_path / "evil_backups"
    evil_bkp_root.mkdir()

    # 1. Out-of-root backup_root -> entire entry rejected before touching anything
    bad_bkp_entry = {
        "game_dir": str(game_dir),
        "exe_dir": str(game_dir),
        "mode": "light_proxy",
        "backup_root": str(evil_bkp_root),
        "created_files": [str(inside_ini), str(outside_abs)],
        "renamed_originals": [],
        "backups": [],
    }
    errs_bkp = rollback_from_manifest_entry(
        bad_bkp_entry,
        allowed_backup_root=safe_bkp_root,
    )
    assert errs_bkp and any("backup_root" in e for e in errs_bkp)
    assert inside_ini.exists()  # rejected upfront without deleting even inside files
    assert outside_abs.read_text(encoding="utf-8") == "DO_NOT_TOUCH"

    # Also test default allowed_backup_root=None rejects arbitrary temp backup_root outside get_writable_data_dir()
    errs_default_root = rollback_from_manifest_entry(bad_bkp_entry)
    assert errs_default_root and any("backup_root" in e for e in errs_default_root)

    # 2. exe_dir escaping game_dir -> rejected upfront
    bad_exe_entry = {
        "game_dir": str(game_dir),
        "exe_dir": str(tmp_path),
        "mode": "light_proxy",
        "backup_root": str(safe_bkp_root),
        "created_files": [str(outside_abs)],
        "renamed_originals": [],
        "backups": [],
    }
    errs_exe = rollback_from_manifest_entry(bad_exe_entry, allowed_backup_root=safe_bkp_root)
    assert errs_exe and any("exe_dir" in e for e in errs_exe)
    assert outside_abs.read_text(encoding="utf-8") == "DO_NOT_TOUCH"

    # 3. Tampered created_files (../outside.txt + absolute outside), renamed_originals traversal, and backups traversal
    tampered_entry = {
        "game_dir": str(game_dir),
        "exe_dir": str(game_dir),
        "mode": "light_proxy",
        "backup_root": str(safe_bkp_root),
        "created_files": [
            "../outside.txt",
            str(outside_abs),
        ],
        "renamed_originals": [
            {"orig_name": "../outside_loader.dll", "renamed_name": "uplay_r1_orig64.dll"},
            {"orig_name": "uplay_r1_loader64.dll", "renamed_name": "..\\outside_loader.dll"},
        ],
        "backups": [
            {
                "backup_id": "evil_bkp_1",
                "original_path": "../outside_restore.dll",
                "backup_path": str(safe_bkp_root / "fake.bak"),
            },
            {
                "backup_id": "evil_bkp_2",
                "original_path": str(game_dir / "uplay_r1_loader64.dll"),
                "backup_path": str(evil_bkp_root / "escaped.bak"),
            },
        ],
    }
    logs: list[str] = []
    errs_tampered = rollback_from_manifest_entry(
        tampered_entry,
        allowed_backup_root=safe_bkp_root,
        on_log=logs.append,
    )
    assert len(errs_tampered) >= 6
    assert any("WARNING" in ln for ln in logs)
    for p in (outside_rel, outside_abs, outside_loader, outside_restore):
        assert p.read_text(encoding="utf-8") == "DO_NOT_TOUCH"


def test_tier_rollback_ordering_runs_tier3_on_selected_game_before_last_game_fallback(tmp_path: Path) -> None:
    game_a = tmp_path / "GameA_OnDiskOnly"
    game_b = tmp_path / "GameB_InManifest"
    game_a.mkdir()
    game_b.mkdir()
    (game_a / "GameA.exe").write_bytes(_make_game_exe("x64"))
    (game_b / "GameB.exe").write_bytes(_make_game_exe("x64"))

    # Game A has an on-disk Light Proxy setup WITHOUT a manifest entry
    (game_a / "uplay_r1_loader64.dll").write_bytes(_make_proxy_dll("x64"))
    (game_a / "uplay_r1_orig64.dll").write_bytes(_make_orig_loader_dll("x64"))
    (game_a / "uplay_ach_map.ini").write_text("[Settings]\nSteamAppId=1001\n", encoding="utf-8")

    # Game B is recorded in deployment_manifest.json as last_game_dir
    manifest_path = tmp_path / "deployment_manifest.json"
    record_deployment_in_manifest(
        game_dir=game_b,
        exe_dir=game_b,
        game_id="1002",
        mode="light_proxy",
        deployed_files=[game_b / "uplay_r1_loader64.dll"],
        renamed_originals=[],
        backups=[],
        created_files=[],
        backup_root=tmp_path / "bkp",
        manifest_path=manifest_path,
    )

    # When Game A is selected, Tier 3 (ondisk_smart) MUST win over Game B's last_game_dir fallback!
    res_a = resolve_rollback_target(game_a, manifest_path=manifest_path)
    assert res_a.tier == "ondisk_smart"
    assert res_a.ondisk_plan is not None
    assert res_a.ondisk_plan.game_dir == game_a

    # Execute Tier 3 on Game A; now Game A has no on-disk proxy left, so resolving again offers Game B last-fallback
    assert execute_ondisk_smart_rollback(res_a.ondisk_plan, backup_root=tmp_path / "bkp") == []
    res_after = resolve_rollback_target(game_a, manifest_path=manifest_path)
    assert res_after.tier == "manifest_last_fallback"
    assert res_after.manifest_entry is not None
    assert res_after.manifest_entry["game_id"] == "1002"

    # And when selected_dir is None, last-game manifest fallback is also returned
    res_none = resolve_rollback_target(None, manifest_path=manifest_path)
    assert res_none.tier == "manifest_last_fallback"
    assert res_none.manifest_entry is not None
    assert res_none.manifest_entry["game_id"] == "1002"


def test_manifest_rollback_removes_entry_by_canonical_key_when_game_dir_resolved_differs(tmp_path: Path) -> None:
    real_game = tmp_path / "RealTarget" / "AC_Rogue"
    real_game.mkdir(parents=True)
    ini_file = real_game / "uplay_ach_map.ini"
    ini_file.write_text("[Settings]\nSteamAppId=311560\n", encoding="utf-8")
    bkp_root = tmp_path / "bkp"
    bkp_root.mkdir()

    # Simulate a deployment recorded via a mapped drive / junction key ("z:\\ac_rogue")
    # while entry["game_dir"] stores the resolved real path.
    mapped_key = "z:\\ac_rogue"
    manifest_path = tmp_path / "deployment_manifest.json"
    entry = {
        "game_dir": str(real_game.resolve()),
        "canonical_key": mapped_key,
        "exe_dir": str(real_game.resolve()),
        "game_id": "311560",
        "mode": "sideload_version_iat",
        "timestamp": "2026-12-15T05:00:00+00:00",
        "deployed_files": [str(ini_file)],
        "renamed_originals": [],
        "backups": [],
        "created_files": [str(ini_file)],
        "backup_root": str(bkp_root),
        "had_foreign_version": False,
    }
    save_deployment_manifest(
        {"version": 1, "last_game_dir": mapped_key, "games": {mapped_key: entry}},
        manifest_path,
    )

    errs = rollback_from_manifest_entry(
        entry,
        manifest_path=manifest_path,
        allowed_backup_root=bkp_root,
    )
    assert errs == []
    assert not ini_file.exists()
    reloaded = load_deployment_manifest(manifest_path)
    assert mapped_key not in reloaded["games"]
    assert reloaded["games"] == {}
    assert reloaded["last_game_dir"] == ""
