"""Deterministic Phase 2 integration tests for `ach_core` across runtime paths, PE ownership,
conflict-safe deployment & rollback, INI contract parity, live JSONL tailing, watcher/GSE pipeline,
config migration, diagnostics log parsing, and distribution packaging.
"""

from __future__ import annotations

import configparser
import json
import re
import sys
import threading
import zipfile
from pathlib import Path
from typing import Any, Dict, List

import pytest

from adapters import (
    ACH_CORE_ACTIONS_FILENAME,
    ACH_CORE_EVENTS_FILENAME,
    AchCoreEventsAdapter,
)
from core.config import (
    ConfigManager,
    HubConfig,
    RegisteredGameProfile,
)
from core.diagnostics import (
    export_diagnostic_bundle,
    parse_uplay_ach_debug_log,
)
from core.file_deployer import compute_sha256
from core.gse_writer import GSESavesWriter
from core.mapper import resolve_ach_core_unlock
from core.pe_detector import (
    ACH_CORE_DIAGNOSTIC_EXPORTS,
    ACH_CORE_MARKER_EXPORT,
    PE_MACHINE_X64,
    PE_MACHINE_X86,
    inspect_ach_core_ownership,
    inspect_game_folder,
    is_ach_core_binary,
    match_ach_core_for_exe,
    parse_pe,
)
from core.proxy_deployer import (
    PROXY_MARKER_EXPORT,
    deploy_ach_core,
    deploy_capture_engine,
    execute_ondisk_smart_rollback,
    generate_ach_core_ini,
    get_deployment_manifest_entry,
    plan_ondisk_smart_rollback,
    resolve_quick_play_plan,
    rollback_ach_core,
    rollback_from_manifest_entry,
)
from core.runtime_paths import (
    ACH_CORE32_DLL,
    ACH_CORE64_DLL,
    PROJECT_ROOT,
    RUNTIME_ASSET_SPECS,
    UPLAY_R1_PROXY32_DLL,
    UPLAY_R1_PROXY64_DLL,
    RuntimePaths,
    resolve_ach_core_dll,
    resolve_runtime_root,
    resolve_uplay_r1_proxy_dll,
)
from core.watch_runtime import AchCoreEventWatchPipeline
from tests.test_pe_detector import _build_synthetic_pe


def _make_game_exe(arch: str = "x64") -> bytes:
    loader = "uplay_r1_loader64.dll" if arch == "x64" else "uplay_r1_loader.dll"
    return _build_synthetic_pe(
        arch=arch,
        is_dll=False,
        static_imports={
            "KERNEL32.dll": ["ExitProcess"],
            "VERSION.dll": ["GetFileVersionInfoSizeW"],
            loader: ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Quit"],
        },
    )


def _make_ach_core_dll(arch: str = "x64", *, extra_export: str = "") -> bytes:
    exports = [
        ACH_CORE_MARKER_EXPORT,
        "ACH_CORE_GetCapturedCount",
        "ACH_CORE_GetRuntimeProductId",
        "ACH_CORE_DrainNotifications",
        "InitializeASI",
        "GetFileVersionInfoSizeW",
        "DirectInput8Create",
    ]
    if extra_export:
        exports.append(extra_export)
    return _build_synthetic_pe(
        arch=arch,
        is_dll=True,
        static_imports={"KERNEL32.dll": ["GetSystemDirectoryW", "LoadLibraryExW"]},
        exports=exports,
    )


def _make_third_party_dll(arch: str = "x64", *, marker: str = "ReShadeInit") -> bytes:
    return _build_synthetic_pe(
        arch=arch,
        is_dll=True,
        static_imports={"KERNEL32.dll": ["LoadLibraryA"]},
        exports=[marker, "GetFileVersionInfoSizeW"],
    )


def _make_legacy_proxy_dll(arch: str = "x64") -> bytes:
    return _build_synthetic_pe(
        arch=arch,
        is_dll=True,
        static_imports={"KERNEL32.dll": ["LoadLibraryW"]},
        exports=[PROXY_MARKER_EXPORT, "UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Quit"],
    )


def _sample_game() -> Dict[str, Any]:
    return {
        "slug": "far_cry_3",
        "name": "Far Cry 3",
        "steam_appid": "220240",
        "uplay_ids": ["46"],
        "key_prefix": "FC3_ACH_",
        "zero_pad": 2,
        "achievements": {
            "1": {"api": "FC3_FIRST_BLOOD", "name": "First Blood", "desc": "Escape the pirates."},
            "2": {"api": "FC3_MUSHROOM", "name": "Magic Mushroom", "desc": "Return to the doctor."},
        },
        "action_map": {
            "FC3_ACTION_WELCOME": "FC3_CLUB_WELCOME",
        },
    }


# --- 1. Runtime Paths Resolution (Dev & Frozen PyInstaller) ---


def test_runtime_paths_resolves_ach_core_and_legacy_proxies_dev_and_frozen(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rp = RuntimePaths.from_root(PROJECT_ROOT)
    assert ACH_CORE32_DLL == rp.ach_core32_dll
    assert ACH_CORE64_DLL == rp.ach_core64_dll
    assert UPLAY_R1_PROXY32_DLL == rp.uplay_r1_proxy32_dll
    assert UPLAY_R1_PROXY64_DLL == rp.uplay_r1_proxy64_dll
    assert rp.ach_core_dll("x86") == rp.ach_core32_dll
    assert rp.ach_core_dll("x64") == rp.ach_core64_dll
    assert resolve_ach_core_dll("x86").name == "ach_core32.dll"
    assert resolve_ach_core_dll("x64").name == "ach_core64.dll"
    assert resolve_uplay_r1_proxy_dll("x86").name == "uplay_r1_proxy32.dll"
    assert resolve_uplay_r1_proxy_dll("x64").name == "uplay_r1_proxy64.dll"

    with pytest.raises(ValueError):
        rp.ach_core_dll("arm64")
    with pytest.raises(ValueError):
        rp.uplay_r1_proxy_dll("mips")

    # Manifest and specs stay in strict key parity
    manifest = rp.load_manifest()
    assert manifest is not None
    spec_keys = {s.key for s in RUNTIME_ASSET_SPECS}
    manifest_keys = {a["key"] for a in manifest["assets"]}
    assert {"ach_core32_x86", "ach_core64_x64"} <= spec_keys
    assert spec_keys == manifest_keys

    # Simulate frozen PyInstaller --onedir layout (<APP_DIR>/Ubisoft_Ach_Hub.exe + <APP_DIR>/runtime/proxy)
    frozen_app = tmp_path / "FrozenDist"
    frozen_proxy = frozen_app / "runtime" / "proxy"
    frozen_internal = frozen_app / "_internal"
    frozen_proxy.mkdir(parents=True)
    frozen_internal.mkdir(parents=True)
    (frozen_app / "Ubisoft_Ach_Hub.exe").write_bytes(b"MZ_EXE")
    (frozen_proxy / "ach_core32.dll").write_bytes(_make_ach_core_dll("x86"))
    (frozen_proxy / "ach_core64.dll").write_bytes(_make_ach_core_dll("x64"))

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(frozen_app / "Ubisoft_Ach_Hub.exe"))
    monkeypatch.setattr(sys, "_MEIPASS", str(frozen_internal), raising=False)

    assert resolve_runtime_root() == frozen_app.resolve()
    assert resolve_ach_core_dll("x86") == (frozen_proxy / "ach_core32.dll").resolve()
    assert resolve_ach_core_dll("x64") == (frozen_proxy / "ach_core64.dll").resolve()


# --- 2. PE Architecture Matching & Ownership Verification ---


def test_pe_detector_matches_x86_x64_and_verifies_ach_core_ownership(tmp_path: Path) -> None:
    exe32 = tmp_path / "Game32.exe"
    exe64 = tmp_path / "Game64.exe"
    some_dll = tmp_path / "Helper.dll"
    not_pe = tmp_path / "readme.bin"

    exe32.write_bytes(_make_game_exe("x86"))
    exe64.write_bytes(_make_game_exe("x64"))
    some_dll.write_bytes(_make_third_party_dll("x64"))
    not_pe.write_bytes(b"NOT_A_PE_BINARY")

    proxy_dir = tmp_path / "rt_proxy"
    proxy_dir.mkdir()
    stub32 = _make_ach_core_dll("x86")
    stub64 = _make_ach_core_dll("x64")
    (proxy_dir / "ach_core32.dll").write_bytes(stub32)
    (proxy_dir / "ach_core64.dll").write_bytes(stub64)

    m32 = match_ach_core_for_exe(exe32, proxy_dir=proxy_dir)
    assert m32.ok is True
    assert m32.machine == PE_MACHINE_X86
    assert m32.arch == "x86"
    assert m32.dll_name == "ach_core32.dll"
    assert m32.source_path == proxy_dir / "ach_core32.dll"

    m64 = match_ach_core_for_exe(exe64, proxy_dir=proxy_dir)
    assert m64.ok is True
    assert m64.machine == PE_MACHINE_X64
    assert m64.arch == "x64"
    assert m64.dll_name == "ach_core64.dll"
    assert m64.source_path == proxy_dir / "ach_core64.dll"

    assert match_ach_core_for_exe(some_dll, proxy_dir=proxy_dir).ok is False
    assert match_ach_core_for_exe(not_pe, proxy_dir=proxy_dir).ok is False

    # Older/rebuilt ach_core DLL (different bytes/SHA-256, still exports ACH_CORE_IsUniversalEngine)
    older_carrier = tmp_path / "version.dll"
    older_carrier.write_bytes(_make_ach_core_dll("x64", extra_export="ACH_CORE_LegacyExtra"))
    own_export_only = inspect_ach_core_ownership(older_carrier, bundled_proxy_dir=proxy_dir)
    assert own_export_only.is_ach_core is True
    assert own_export_only.has_marker_export is True
    assert own_export_only.sha256_matched is False

    # Third-party ReShade / ASI Loader DLL -> MUST NOT match ownership
    foreign_ver = tmp_path / "foreign_version.dll"
    foreign_ver.write_bytes(_make_third_party_dll("x64"))
    assert is_ach_core_binary(foreign_ver, bundled_proxy_dir=proxy_dir) is False


@pytest.mark.parametrize("real_dll,exp_arch", [(ACH_CORE32_DLL, "x86"), (ACH_CORE64_DLL, "x64")])
def test_compiled_ach_core_exports_and_ownership(real_dll: Path, exp_arch: str) -> None:
    # DLLs are never committed, so a clean checkout (such as CI) does not have them.
    if not real_dll.is_file():
        pytest.skip(f"{real_dll.name} is not built")
    pe_real = parse_pe(real_dll)
    assert pe_real.is_pe and pe_real.is_dll and pe_real.arch == exp_arch
    assert ACH_CORE_DIAGNOSTIC_EXPORTS.issubset(set(pe_real.export_names))
    own_real = inspect_ach_core_ownership(real_dll)
    assert own_real.is_ach_core is True
    assert own_real.has_marker_export is True
    assert own_real.sha256_matched is True


# --- 3. Conflict-Safe Carrier Deployment, Idempotent Update & Manifest Rollback ---


def test_ach_core_clean_deploy_third_party_fallback_idempotency_and_rollback(tmp_path: Path) -> None:
    proxy_dir = tmp_path / "proxy_rt"
    proxy_dir.mkdir()
    ach64_v1 = _make_ach_core_dll("x64")
    ach64_v2 = _make_ach_core_dll("x64", extra_export="ACH_CORE_V2Marker")
    (proxy_dir / "ach_core64.dll").write_bytes(ach64_v1)
    (proxy_dir / "uplay_r1_proxy64.dll").write_bytes(_make_legacy_proxy_dll("x64"))

    bkp_root = tmp_path / "writable_data" / "deploy_backups" / "ach_core"
    manifest_path = tmp_path / "writable_data" / "deploy_backups" / "deployment_manifest.json"
    game = _sample_game()

    # Case A: Clean deploy (mode="auto" prefers ach_core -> version.dll + ach_core.ini with WriteGSE=1)
    clean_dir = tmp_path / "GameClean"
    clean_dir.mkdir()
    (clean_dir / "farcry3_d3d11.exe").write_bytes(_make_game_exe("x64"))

    rep1 = deploy_capture_engine(
        game,
        clean_dir,
        mode="auto",
        carrier="auto",
        proxy_runtime_dir=proxy_dir,
        backup_root=bkp_root,
        manifest_path=manifest_path,
    )
    assert rep1.ok is True
    assert rep1.engine == "ach_core"
    assert rep1.carrier == "version.dll"
    assert (clean_dir / "version.dll").read_bytes() == ach64_v1
    assert (clean_dir / "ach_core.ini").is_file()
    ini_text = (clean_dir / "ach_core.ini").read_text(encoding="utf-8")
    assert "WriteGSE = 1" in ini_text
    assert "WriteGoldberg = 0" in ini_text

    # Verify manifest entry records carrier + ach_core.ini + SHA-256 + engine="ach_core"
    man_entry, used_fallback = get_deployment_manifest_entry(clean_dir, manifest_path=manifest_path)
    assert man_entry is not None and not used_fallback
    assert man_entry["mode"] == "ach_core"
    assert man_entry["engine"] == "ach_core"
    assert man_entry["carrier"] == "version.dll"
    artifacts = man_entry["deployed_artifacts"]
    assert len(artifacts) == 2
    assert artifacts[0]["role"] == "carrier"
    assert artifacts[0]["sha256"] == compute_sha256(clean_dir / "version.dll")
    assert artifacts[1]["role"] == "config"
    assert artifacts[1]["sha256"] == compute_sha256(clean_dir / "ach_core.ini")

    # Quick Play plan sees installed ach_core as READY
    qp_ready = resolve_quick_play_plan(
        inspect_game_folder(clean_dir),
        proxy_runtime_dir=proxy_dir,
        capture_engine="auto",
    )
    assert qp_ready.action == "launch_ach_core"
    assert qp_ready.ach_core_ready is True

    # Idempotent re-deploy with identical SHA-256 skips overwrite
    rep_idem = deploy_ach_core(
        game,
        clean_dir,
        proxy_runtime_dir=proxy_dir,
        backup_root=bkp_root,
        manifest_path=manifest_path,
    )
    assert rep_idem.ok is True
    assert rep_idem.deployments[0].status == "skipped"

    # Upgrade re-deploy with newer ach_core64.dll updates in place without creating bogus user backups
    (proxy_dir / "ach_core64.dll").write_bytes(ach64_v2)
    rep_upg = deploy_ach_core(
        game,
        clean_dir,
        proxy_runtime_dir=proxy_dir,
        backup_root=bkp_root,
        manifest_path=manifest_path,
    )
    assert rep_upg.ok is True
    assert (clean_dir / "version.dll").read_bytes() == ach64_v2
    assert rep_upg.backups == []

    # Manifest-backed rollback removes only Hub-owned version.dll + ach_core.ini
    up_entry, _ = get_deployment_manifest_entry(clean_dir, manifest_path=manifest_path)
    assert up_entry is not None
    rb_errors = rollback_from_manifest_entry(
        up_entry,
        manifest_path=manifest_path,
        allowed_backup_root=tmp_path / "writable_data",
    )
    assert rb_errors == []
    assert not (clean_dir / "version.dll").exists()
    assert not (clean_dir / "ach_core.ini").exists()
    assert get_deployment_manifest_entry(clean_dir, manifest_path=manifest_path)[0] is None

    # Case B: Conflict with third-party version.dll -> byte-exact preservation + fallback to dinput8.dll
    conflict_dir = tmp_path / "GameThirdPartyVer"
    conflict_dir.mkdir()
    (conflict_dir / "farcry3_d3d11.exe").write_bytes(_make_game_exe("x64"))
    third_party_bytes = _make_third_party_dll("x64", marker="UltimateASILoader")
    ver_file = conflict_dir / "version.dll"
    ver_file.write_bytes(third_party_bytes)
    ver_sha_before = compute_sha256(ver_file)

    rep_fb = deploy_ach_core(
        game,
        conflict_dir,
        carrier="auto",
        proxy_runtime_dir=proxy_dir,
        backup_root=bkp_root,
        manifest_path=manifest_path,
    )
    assert rep_fb.ok is True
    assert rep_fb.carrier == "dinput8.dll"
    assert ver_file.read_bytes() == third_party_bytes
    assert compute_sha256(ver_file) == ver_sha_before
    assert (conflict_dir / "dinput8.dll").read_bytes() == ach64_v2
    assert (conflict_dir / "ach_core.ini").is_file()

    # Rollback removes dinput8.dll + ach_core.ini while leaving third-party version.dll untouched
    assert rollback_ach_core(rep_fb) == []
    assert not (conflict_dir / "dinput8.dll").exists()
    assert not (conflict_dir / "ach_core.ini").exists()
    assert ver_file.read_bytes() == third_party_bytes

    # Case C: Both version.dll and dinput8.dll are third-party + scripts/ ASI folder exists -> scripts/ach_core.asi
    asi_dir = conflict_dir / "scripts"
    asi_dir.mkdir()
    third_party_dinput = _make_third_party_dll("x64", marker="ThirdPartyDinput8")
    (conflict_dir / "dinput8.dll").write_bytes(third_party_dinput)

    rep_asi = deploy_ach_core(
        game,
        conflict_dir,
        carrier="auto",
        proxy_runtime_dir=proxy_dir,
        backup_root=bkp_root,
        manifest_path=manifest_path,
    )
    assert rep_asi.ok is True
    assert rep_asi.carrier == "scripts/ach_core.asi"
    assert (asi_dir / "ach_core.asi").read_bytes() == ach64_v2
    assert ver_file.read_bytes() == third_party_bytes
    assert (conflict_dir / "dinput8.dll").read_bytes() == third_party_dinput

    # Tier 3 On-Disk Smart Rollback removes scripts/ach_core.asi + ach_core.ini and preserves third-party DLLs
    ondisk_plan = plan_ondisk_smart_rollback(conflict_dir)
    assert ondisk_plan is not None
    assert execute_ondisk_smart_rollback(ondisk_plan, backup_root=bkp_root) == []
    assert not (asi_dir / "ach_core.asi").exists()
    assert not (conflict_dir / "ach_core.ini").exists()
    assert ver_file.read_bytes() == third_party_bytes
    assert (conflict_dir / "dinput8.dll").read_bytes() == third_party_dinput

    # Case D: All carriers occupied by third-party files (no scripts/ dir) -> fails safely without overwriting
    asi_dir.rmdir()
    rep_blocked = deploy_ach_core(
        game,
        conflict_dir,
        carrier="auto",
        proxy_runtime_dir=proxy_dir,
        backup_root=bkp_root,
        manifest_path=manifest_path,
    )
    assert rep_blocked.ok is False
    assert rep_blocked.conflicts
    assert ver_file.read_bytes() == third_party_bytes
    assert (conflict_dir / "dinput8.dll").read_bytes() == third_party_dinput


# --- 4. ach_core.ini Contract Parity Against ach_core/ach_core_persistence.cpp ---


def test_ach_core_ini_contract_parity_with_cpp_persistence() -> None:
    cpp_path = PROJECT_ROOT / "ach_core" / "ach_core_persistence.cpp"
    cpp_source = cpp_path.read_text(encoding="utf-8")

    # Extract all key == "<KeyName>" comparisons inside LoadAchCoreIniFromPath
    fn_start = cpp_source.index("bool LoadAchCoreIniFromPath")
    fn_end = cpp_source.index("return true;", fn_start)
    fn_body = cpp_source[fn_start:fn_end]
    cpp_keys = set(re.findall(r'key\s*==\s*"([^"]+)"', fn_body))
    cpp_sections = set(re.findall(r'section\s*==\s*"([^"]+)"', fn_body))

    assert {
        "SteamAppId",
        "ProductId",
        "KeyPrefix",
        "WriteGSE",
        "WriteGoldberg",
        "WriteCodex",
        "CustomJsonDir",
        "GamesDbPath",
        "DebugLog",
        "IdOffset",
    }.issubset(cpp_keys)
    assert {"Settings", "Map", "ActionMap"}.issubset(cpp_sections)

    ini_text = generate_ach_core_ini(_sample_game())
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    parser.read_string(ini_text)

    assert set(parser.sections()) == {"Settings", "Map", "ActionMap"}
    generated_settings_keys = set(parser["Settings"].keys())
    expected_canonical_keys = {
        "SteamAppId",
        "ProductId",
        "KeyPrefix",
        "WriteGSE",
        "WriteGoldberg",
        "WriteCodex",
        "CustomJsonDir",
        "GamesDbPath",
        "DebugLog",
        "IdOffset",
    }
    assert generated_settings_keys == expected_canonical_keys
    assert generated_settings_keys.issubset(cpp_keys)
    assert parser["Settings"]["SteamAppId"] == "220240"
    assert parser["Settings"]["ProductId"] == "46"
    assert parser["Settings"]["WriteGSE"] == "1"
    assert parser["Settings"]["WriteGoldberg"] == "0"
    assert parser["Settings"]["DebugLog"] == "1"
    assert parser["Map"]["1"] == "FC3_FIRST_BLOOD"
    assert parser["Map"]["2"] == "FC3_MUSHROOM"
    assert parser["ActionMap"]["FC3_ACTION_WELCOME"] == "FC3_CLUB_WELCOME"


# --- 5. Live JSONL Adapter: Incremental Tailing, Partial Lines, Truncation, R1+R2 & Action Isolation ---


def test_ach_core_events_adapter_tailing_partial_lines_truncation_r1_r2_and_action_isolation(
    tmp_path: Path,
) -> None:
    game_dir = tmp_path / "GameSession"
    game_dir.mkdir()
    gse_root = tmp_path / "GSE Saves"
    writer = GSESavesWriter(gse_saves_root=gse_root)
    game = _sample_game()
    logs: List[str] = []
    discovered_pids: List[str] = []

    adapter = AchCoreEventsAdapter(
        on_log=logs.append,
        on_product_id=lambda pid, _rec: discovered_pids.append(pid),
    )

    # 1. Delayed file creation: polling before ach_core_events.jsonl exists returns []
    assert adapter.poll_once(game, writer, game_dir=game_dir) == []

    # 2. Strict channel isolation: write ach_core_actions.jsonl -> MUST NEVER be ingested
    actions_file = game_dir / ACH_CORE_ACTIONS_FILENAME
    actions_file.write_text(
        '{"event":"action_completed","gen":"R1","module":"uplay_r1_loader.dll","product_id":"46","action_id":"ACT_1","timestamp":1700000001}\n'
        '{"event":"achievement_unlock","gen":"R1","source_fn":"UPLAY_ACH_EarnAchievement","raw_id":1,"mapped_id":1,"earned_time":1700000002}\n',
        encoding="utf-8",
    )
    assert adapter.poll_once(game, writer, game_dir=game_dir) == []
    assert writer.read_achievements("220240") == {}

    # Even explicit events_path pointing to ach_core_actions.jsonl is strictly rejected
    bad_adapter = AchCoreEventsAdapter(events_path=actions_file, on_log=logs.append)
    assert bad_adapter.poll_once(game, writer, game_dir=game_dir) == []
    assert writer.read_achievements("220240") == {}

    # 3. UTF-8 BOM + runtime ProductId discovery + malformed JSON + partial trailing line (no \n)
    events_file = game_dir / ACH_CORE_EVENTS_FILENAME
    part1 = (
        '\ufeff{"event":"product_id","gen":"R1","source_fn":"UPLAY_Start","module":"uplay_r1_loader.dll","product_id":46,"timestamp":1700000010}\n'
        "{malformed_json_line_should_be_skipped\n"
        "[1, 2, 3]\n"
        '{"event":"action_completed","gen":"R1","action_id":"SHOULD_BE_IGNORED","timestamp":1700000011}\n'
        '{"event":"achievement_unlock","gen":"R1","source_fn":"UPLAY_ACH_EarnAchievement","module":"uplay_r1_loader.dll","product_id":"46","steam_appid":"220240","raw_id":1,"mapped_id":1,"api_key":"Achievement_1","status":"journal_only","earned_time":1700000100}\n'
        '{"event":"achievement_unlock","gen":"R1","source_fn":"UPLAY_ACH_Write","raw_id":2,"mapped_id":2'
    )
    events_file.write_bytes(part1.encode("utf-8"))

    res_poll1 = adapter.poll_once(game, writer, game_dir=game_dir)
    assert len(res_poll1) == 1
    assert res_poll1[0].api_key == "FC3_FIRST_BLOOD"
    assert res_poll1[0].status == "written"
    assert res_poll1[0].earned_time == 1700000100
    assert adapter.latest_product_id == "46"
    assert discovered_pids == ["46"]

    # Complete the partial line + append an R2 UPC_AchievementUnlock record (prefix+zero_pad fallback ID 5 -> FC3_ACH_05)
    with events_file.open("ab") as fh:
        fh.write(
            b',"api_key":"Achievement_2","earned_time":1700000200}\n'
            b'{"event":"product_id","gen":"R2","source_fn":"UPC_Init","module":"upc_r2_loader64.dll","product_id":5705,"timestamp":1700000250}\n'
            b'{"event":"achievement_unlock","gen":"R2","source_fn":"UPC_AchievementUnlock","module":"upc_r2_loader64.dll","product_id":"5705","raw_id":5,"mapped_id":5,"api_key":"Achievement_5","earned_time":1700000300}\n'
        )

    res_poll2 = adapter.poll_once(game, writer, game_dir=game_dir)
    assert [r.api_key for r in res_poll2] == ["FC3_MUSHROOM", "FC3_ACH_05"]
    assert adapter.latest_product_id == "5705"
    assert adapter.discovered_product_ids == ("46", "5705")

    # 4. Truncation / rotation on game relaunch -> resets offset to 0 and ingests new unlock ID 9
    events_file.write_text(
        '{"event":"achievement_unlock","gen":"R2","source_fn":"UPC_AchievementUnlock","raw_id":9,"mapped_id":9,"api_key":"Achievement_9","earned_time":1700000400}\n',
        encoding="utf-8",
    )
    res_poll3 = adapter.poll_once(game, writer, game_dir=game_dir)
    assert [r.api_key for r in res_poll3] == ["FC3_ACH_09"]


# --- 6. End-to-End Pipeline: ach_core_events.jsonl -> Pipeline -> Mapper -> Locked GSE Writer ---


def test_end_to_end_pipeline_exact_gse_json_mirror_collision_guard_and_idempotency(tmp_path: Path) -> None:
    game_dir = tmp_path / "GameE2E"
    game_dir.mkdir()
    gse_root = tmp_path / "GSE Saves"
    gb_root = tmp_path / "Goldberg SteamEmu Saves"
    writer = GSESavesWriter(
        gse_saves_root=gse_root,
        mirror_goldberg_steam=True,
        goldberg_steam_root=gb_root,
    )
    game = _sample_game()

    pipeline = AchCoreEventWatchPipeline(
        game=game,
        writer=writer,
        game_dir=game_dir,
        duplicate_window_ms=15000,
    )

    events_file = game_dir / ACH_CORE_EVENTS_FILENAME
    events_file.write_text(
        '{"event":"achievement_unlock","gen":"R1","source_fn":"UPLAY_ACH_EarnAchievement","raw_id":1,"mapped_id":1,"api_key":"Achievement_1","earned_time":1700000500}\n'
        '{"event":"achievement_unlock","gen":"R1","source_fn":"UPLAY_ACH_EarnAchievement","raw_id":1,"mapped_id":1,"api_key":"Achievement_1","earned_time":1700000999}\n',
        encoding="utf-8",
    )

    results = pipeline.poll_once()
    # Second duplicate event in same burst is suppressed by UnlockEventGuard
    assert len(results) == 1
    gse_json_path = gse_root / "220240" / "achievements.json"
    gb_json_path = gb_root / "220240" / "achievements.json"
    assert gse_json_path.is_file()
    assert gb_json_path.is_file()

    gse_data = json.loads(gse_json_path.read_text(encoding="utf-8"))
    gb_data = json.loads(gb_json_path.read_text(encoding="utf-8"))
    expected = {
        "FC3_FIRST_BLOOD": {
            "description": "Escape the pirates.",
            "displayName": "First Blood",
            "earned": True,
            "earned_time": 1700000500,
        }
    }
    assert gse_data == expected
    assert gb_data == expected

    # Re-syncing existing events via sync_existing is idempotent and preserves original earned_time
    sync_res = pipeline.adapter.sync_existing(game, writer, game_dir=game_dir)
    assert all(r.status == "already_earned" for r in sync_res)
    assert json.loads(gse_json_path.read_text(encoding="utf-8")) == expected

    # Collision-safe mapper guard: colliding leading-zero entries ('01' vs '1') refuse ambiguous int lookup
    colliding_game = {
        "steam_appid": "999999",
        "achievements": {
            "01": {"api": "ACH_LEADING_ZERO"},
            "1": {"api": "ACH_PLAIN_ONE"},
        },
    }
    assert resolve_ach_core_unlock(1, colliding_game) == (None, None, None)
    assert resolve_ach_core_unlock("01", colliding_game) == ("ACH_LEADING_ZERO", None, None)

    # Concurrent multi-threaded locked writes on GSESavesWriter produce zero lost updates
    threads = [
        threading.Thread(
            target=writer.record_unlock,
            kwargs={"steam_appid": "220240", "api_key": f"CONCURRENT_ACH_{idx}", "earned_time": 1700001000 + idx},
        )
        for idx in range(16)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    merged_after = json.loads(gse_json_path.read_text(encoding="utf-8"))
    assert "FC3_FIRST_BLOOD" in merged_after
    for idx in range(16):
        assert merged_after[f"CONCURRENT_ACH_{idx}"]["earned"] is True


# --- 7. Config Migration, Debug Log Parser & Packaging Contract ---


def test_config_lossless_migration_and_debug_log_diagnostics_and_packaging(tmp_path: Path) -> None:
    # 1. Lossless config migration from pre-ach_core hub_config.json
    cfg_path = tmp_path / "hub_config.json"
    legacy_payload = {
        "steam_api_key": "LEGACY_STEAM_KEY",
        "ubisoft_cache_path": r"D:\Ubisoft\cache",
        "mirror_goldberg": False,
        "tray_autowatch_enabled": True,
        "registered_games": [
            {
                "game_key": "far_cry_3",
                "exe_name": "farcry3_d3d11.exe",
                "game_dir": r"D:\Games\Far Cry 3",
                "adapter_name": "Mini_Uplay_API_Emu (R1)",
                "game_name": "Far Cry 3",
            }
        ],
        "custom_user_field": {"preserve": True},
    }
    cfg_path.write_text(json.dumps(legacy_payload), encoding="utf-8")

    mgr = ConfigManager(cfg_path)
    loaded = mgr.load()
    assert isinstance(loaded, HubConfig)
    assert loaded.capture_engine == "auto"
    assert loaded.ach_core_carrier == "auto"
    assert loaded.mirror_goldberg is False
    assert loaded.steam_api_key == "LEGACY_STEAM_KEY"
    assert loaded.tray_autowatch_enabled is True
    assert len(loaded.registered_games) == 1
    assert isinstance(loaded.registered_games[0], RegisteredGameProfile)

    # Modify ach_core settings and re-save -> preserves mirror_goldberg=False + custom_user_field
    loaded.capture_engine = "ach_core"
    loaded.ach_core_carrier = "dinput8.dll"
    mgr.save(loaded)

    persisted_raw = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert persisted_raw["capture_engine"] == "ach_core"
    assert persisted_raw["ach_core_carrier"] == "dinput8.dll"
    assert persisted_raw["mirror_goldberg"] is False
    assert persisted_raw["custom_user_field"] == {"preserve": True}

    # Invalid values normalize safely back to 'auto'
    invalid_cfg = HubConfig.from_dict({"capture_engine": "bogus", "ach_core_carrier": 123, "mirror_goldberg": True})
    assert invalid_cfg.capture_engine == "auto"
    assert invalid_cfg.ach_core_carrier == "auto"
    assert invalid_cfg.mirror_goldberg is True

    # 2. uplay_ach_debug.log read-only parser
    game_dir = tmp_path / "DiagGame"
    game_dir.mkdir()
    (game_dir / "ACC.exe").write_bytes(_make_game_exe("x64"))
    (game_dir / "version.dll").write_bytes(_make_ach_core_dll("x64"))
    dbg_log = game_dir / "uplay_ach_debug.log"
    dbg_log.write_text(
        "[2026-12-20 01:00:00][x64] DLL loaded: Self=version.dll | Base=0x7ff00000 | Orig=ach_core_dynamic (LAZY) | SteamAppId=111 | WriteGSE=0 | WriteGoldberg=0 | MapEntries=1 | IdOffset=0 | ProductId=111 | Exe=OldSession.exe\n"
        "[2026-12-20 01:00:01][x64] ERROR: Old session error should be ignored when last_session_only=True\n"
        "[2026-12-21 04:00:00][x64] DLL loaded: Self=version.dll | Base=0x7ffa12340000 | Orig=ach_core_dynamic (LAZY) | SteamAppId=311560 | WriteGSE=0 | WriteGoldberg=0 | MapEntries=45 | IdOffset=0 | ProductId=(auto) | Exe=ACC.exe\n"
        "[2026-12-21 04:00:01][x64] Registered ntdll!LdrRegisterDllNotification (lock-free 128-slot ring buffer active).\n"
        "[2026-12-21 04:00:01][x64] WARNING: Could not inline-hook kernelbase.dll!LoadLibraryExW; relying on LdrRegisterDllNotification.\n"
        "[2026-12-21 04:00:02][x64] Hooked uplay_r1_loader64.dll!UPLAY_ACH_EarnAchievement | RVA=0x1450 | Aliases=1 | Stage1=INLINE_TRAMPOLINE | Stage2_EAT=RELAY_ACTIVE\n"
        "[2026-12-21 04:00:02][x64] HookEngine summary for uplay_r1_loader64.dll (0x7ffb0000): hooked_exports=4\n"
        "[2026-12-21 04:00:02][x64] Stage3 IAT/DelayLoad patched on ACC.exe: patched_slots=2\n"
        "[2026-12-21 04:00:03][x64] UPLAY_Start called -> UplayId=895 | Module=uplay_r1_loader64.dll\n"
        "[2026-12-21 04:00:10][x64] UPLAY_ACH_EarnAchievement -> RawID=1 | MappedID=1 -> Key=ACRogue_Ach_1 | Module=uplay_r1_loader64.dll\n"
        "[2026-12-21 04:00:15][x64] UPC_AchievementUnlock -> RawID=2 | MappedID=2 -> Key=ACRogue_Ach_2 | Module=upc_r2_loader64.dll\n",
        encoding="utf-8",
    )

    parsed = parse_uplay_ach_debug_log(dbg_log)
    assert parsed.exists is True
    assert parsed.healthy is True
    assert parsed.engine == "ach_core"
    assert parsed.engine_version == "2.0"
    assert parsed.arch == "x64"
    assert parsed.carrier_dll == "version.dll"
    assert parsed.exe_name == "ACC.exe"
    assert parsed.steam_appid == "311560"
    assert parsed.product_id == "895"
    assert parsed.write_gse is False
    assert parsed.write_goldberg is False
    assert "uplay_r1_loader64.dll" in parsed.hooked_modules
    assert "upc_r2_loader64.dll" in parsed.hooked_modules
    assert "ACC.exe" in parsed.hooked_modules
    assert parsed.captured_unlock_count == 2
    assert parsed.unlocked_keys == ["ACRogue_Ach_1", "ACRogue_Ach_2"]
    assert len(parsed.warnings) == 1
    assert parsed.errors == []

    # Verify export_diagnostic_bundle does NOT misclassify Hub-owned ach_core version.dll as FOREIGN_VERSION_DLL
    gse_dir = tmp_path / "gse"
    gb_dir = tmp_path / "gb"
    gse_dir.mkdir()
    gb_dir.mkdir()
    out_zip = tmp_path / "bundle.zip"
    export_diagnostic_bundle(
        out_zip,
        game_entry={"slug": "ac_rogue", "name": "AC Rogue", "steam_appid": "311560", "uplay_ids": ["895"]},
        game_dir=game_dir,
        manifest_path=tmp_path / "no_manifest.json",
        gse_saves_root=gse_dir,
        goldberg_saves_root=gb_dir,
    )
    with zipfile.ZipFile(out_zip, "r") as zf:
        summary_txt = zf.read("summary.txt").decode("utf-8")
        assert "FOREIGN_VERSION_DLL" not in summary_txt

    # 3. Packaging verification (Ubisoft_Ach_Hub.spec & build_exe.ps1)
    spec_text = (PROJECT_ROOT / "Ubisoft_Ach_Hub.spec").read_text(encoding="utf-8")
    assert 'collect_submodules("adapters")' in spec_text
    build_ps1 = (PROJECT_ROOT / "build_exe.ps1").read_text(encoding="utf-8")
    assert '"ach_core32.dll"' in build_ps1
    assert '"ach_core64.dll"' in build_ps1
    assert "\\\\(build|tests)\\\\" in build_ps1


def test_x86_deploy_standalone_legacy_mode_and_main_adapter_wiring(tmp_path: Path) -> None:
    import main as hub_main

    assert "ach_core Universal Hook (JSONL)" in hub_main.ADAPTER_OPTIONS
    assert hub_main.ADAPTER_OPTIONS[0] == "Mini_Uplay_API_Emu (R1)"

    # Verify x86 game EXE -> ach_core32.dll deployment + standalone WriteGSE=1 / WriteGoldberg=1
    proxy_dir = tmp_path / "proxy_rt32"
    proxy_dir.mkdir()
    ach32 = _make_ach_core_dll("x86")
    legacy32 = _make_legacy_proxy_dll("x86")
    (proxy_dir / "ach_core32.dll").write_bytes(ach32)
    (proxy_dir / "uplay_r1_proxy32.dll").write_bytes(legacy32)

    bkp_root = tmp_path / "data" / "deploy_backups" / "ach_core"
    manifest_path = tmp_path / "data" / "deploy_backups" / "deployment_manifest.json"
    game = _sample_game()

    game32_dir = tmp_path / "Game32"
    game32_dir.mkdir()
    (game32_dir / "farcry3.exe").write_bytes(_make_game_exe("x86"))

    rep_standalone = deploy_capture_engine(
        game,
        game32_dir,
        mode="ach_core",
        carrier="dinput8.dll",
        standalone=True,
        write_goldberg=True,
        proxy_runtime_dir=proxy_dir,
        backup_root=bkp_root,
        manifest_path=manifest_path,
    )
    assert rep_standalone.ok is True
    assert rep_standalone.arch == "x86"
    assert rep_standalone.carrier == "dinput8.dll"
    assert (game32_dir / "dinput8.dll").read_bytes() == ach32
    ini_standalone = (game32_dir / "ach_core.ini").read_text(encoding="utf-8")
    assert "WriteGSE = 1" in ini_standalone
    assert "WriteGoldberg = 1" in ini_standalone
    assert rollback_ach_core(rep_standalone) == []
    assert not (game32_dir / "dinput8.dll").exists()

    # Verify explicit legacy_r1_proxy mode preserves legacy loader-proxy deployment untouched
    rep_legacy = deploy_capture_engine(
        game,
        game32_dir,
        mode="legacy_r1_proxy",
        proxy_runtime_dir=proxy_dir,
        backup_root=tmp_path / "data" / "deploy_backups" / "r1_proxy",
        manifest_path=manifest_path,
    )
    assert rep_legacy.ok is True
    assert rep_legacy.engine == "legacy_r1_proxy"
    assert (game32_dir / "uplay_r1_loader.dll").read_bytes() == legacy32
    assert (game32_dir / "uplay_ach_map.ini").is_file()

    # Verify coalesced background trigger on AchCoreEventWatchPipeline
    gse_root = tmp_path / "gse32"
    writer = GSESavesWriter(gse_saves_root=gse_root)
    pipeline = AchCoreEventWatchPipeline(game=game, writer=writer, game_dir=game32_dir)
    (game32_dir / ACH_CORE_EVENTS_FILENAME).write_text(
        '{"event":"achievement_unlock","gen":"R1","source_fn":"UPLAY_ACH_Write","raw_id":2,"mapped_id":2,"earned_time":1700000888}\n',
        encoding="utf-8",
    )
    pipeline.trigger_coalesced("fc3_32")
    assert pipeline.coalescer.wait_idle(timeout=5.0) is True
    drained = pipeline.drain_results()
    assert len(drained) == 1
    assert writer.read_achievements("220240")["FC3_MUSHROOM"]["earned"] is True

