"""Phase 1 offline unit tests: vdat/Protobuf cache inspection, system proxy DLL selection,
emulator save-source detection, PE arch cross-checks, and early-exit diagnostics.
"""

from __future__ import annotations

import hashlib
import json
import struct
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from core.detector import (
    R1_DLLS,
    R2_DLLS,
    detect_emulator_save_sources,
    scan_game_folder,
)
from core.diagnostics import diagnose_early_exit, export_diagnostic_bundle
from core.pe_detector import (
    SYSTEM_PROXY_DLL_PRIORITY,
    can_sideload_version_iat_hook,
    select_system_proxy_dll,
)
from core.ubisoft_cache import (
    UBISOFT_CONFIG_VDAT_ENCRYPTED,
    find_ubisoft_archive,
    find_ubisoft_configurations_paths,
    inspect_ubisoft_configurations,
    is_encrypted_vdat_bytes,
    merge_config_blocks,
    parse_ubisoft_configurations_bytes,
    read_ubisoft_archive_in_memory,
    resolve_configurations_metadata_for_spec,
)
from tests.test_pe_detector import _build_synthetic_pe


def _pb_varint(value: int) -> bytes:
    out = bytearray()
    v = int(value)
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _pb_field_varint(field_num: int, value: int) -> bytes:
    return _pb_varint((field_num << 3) | 0) + _pb_varint(value)


def _pb_field_bytes(field_num: int, payload: bytes) -> bytes:
    return _pb_varint((field_num << 3) | 2) + _pb_varint(len(payload)) + payload


def _deterministic_high_entropy_bytes(length: int, seed: bytes = b"phase1-vdat-seed") -> bytes:
    buf = bytearray()
    counter = 0
    while len(buf) < length:
        buf.extend(hashlib.sha256(seed + struct.pack("<I", counter)).digest())
        counter += 1
    return bytes(buf[:length])


def _build_synthetic_vdat(
    *,
    key_id_hex: str = "0123456789abcdef0123456789abcdef",
    iv: Optional[bytes] = None,
    tag: Optional[bytes] = None,
    ciphertext: Optional[bytes] = None,
) -> bytes:
    nonce = iv if iv is not None else _deterministic_high_entropy_bytes(12, b"iv")
    auth_tag = tag if tag is not None else _deterministic_high_entropy_bytes(16, b"tag")
    body = ciphertext if ciphertext is not None else _deterministic_high_entropy_bytes(256, b"ct")
    header = (
        _pb_field_varint(1, 1)
        + _pb_field_bytes(2, key_id_hex.encode("ascii"))
        + _pb_field_bytes(3, nonce)
        + _pb_field_bytes(4, auth_tag)
    )
    return struct.pack("<I", len(header)) + header + body


class _FakeReadOnlyRegistry:
    """Deterministic in-memory read-only registry stub."""

    def __init__(
        self,
        subkeys: Optional[Dict[Tuple[str, str], List[str]]] = None,
        values: Optional[Dict[Tuple[str, str, str], str]] = None,
    ) -> None:
        self._subkeys = dict(subkeys or {})
        self._values = dict(values or {})

    def get_value(self, hive: str, subkey: str, value_name: str) -> Optional[str]:
        return self._values.get((hive, subkey, value_name))

    def enum_subkeys(self, hive: str, subkey: str) -> List[str]:
        return list(self._subkeys.get((hive, subkey), []))


def test_encrypted_vdat_detection_inspection_and_archive_fallback(tmp_path: Path) -> None:
    local_appdata = tmp_path / "LocalAppData"
    launcher_dir = tmp_path / "Ubisoft Game Launcher"
    cfg_dir = local_appdata / "Ubisoft Game Launcher" / "cache" / "configuration"
    ach_dir = launcher_dir / "cache" / "achievements"
    cfg_dir.mkdir(parents=True)
    ach_dir.mkdir(parents=True)

    vdat_lower = _build_synthetic_vdat(key_id_hex="a1b2c3d4e5f60718293a4b5c6d7e8f90")
    vdat_upper = _build_synthetic_vdat(key_id_hex="A1B2C3D4E5F60718293A4B5C6D7E8F90")
    assert is_encrypted_vdat_bytes(vdat_lower) is True
    assert is_encrypted_vdat_bytes(vdat_upper) is True

    # Plaintext YAML and zero-entropy padding must NOT be misclassified as encrypted .vdat
    assert is_encrypted_vdat_bytes(b"version: 2.0\nroot:\n  name: Far Cry 6\n  achievements: 5266_fc6\n") is False
    low_entropy_vdat = _build_synthetic_vdat(ciphertext=b"\x00" * 256)
    assert is_encrypted_vdat_bytes(low_entropy_vdat) is False

    vdat_path = cfg_dir / "configurations.vdat"
    vdat_path.write_bytes(vdat_lower)

    # Candidate path discovery preserves backward-compatible [0], [1] indices and includes .vdat
    env = {"LOCALAPPDATA": str(local_appdata)}
    paths = find_ubisoft_configurations_paths(launcher_dirs=[launcher_dir], env=env)
    assert paths[0] == cfg_dir / "configurations"
    assert paths[1] == launcher_dir / "cache" / "configuration" / "configurations"
    assert vdat_path in paths

    # parse_ubisoft_configurations_bytes returns [] cleanly on encrypted .vdat
    assert parse_ubisoft_configurations_bytes(vdat_lower) == []

    status = inspect_ubisoft_configurations(launcher_dirs=[launcher_dir], env=env)
    assert status.path == vdat_path
    assert status.format == "vdat_encrypted"
    assert status.diagnostic_code == UBISOFT_CONFIG_VDAT_ENCRYPTED
    assert status.blocks == ()
    assert vdat_path.is_file()
    assert not (cfg_dir / "configurations").exists()

    # Create a valid extensionless achievement ZIP archive in cache/achievements/<id>_<spec>
    archive_file = ach_dir / "5266_fc6spec"
    with zipfile.ZipFile(archive_file, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("en-US_loc.txt", "1\tViva Libertad\tComplete the prologue.\n")

    reg = _FakeReadOnlyRegistry(
        values={("HKLM", r"Software\WOW6432Node\Ubisoft\Launcher", "InstallDir"): str(launcher_dir)}
    )
    resolved_archive, meta = find_ubisoft_archive(
        "5266",
        cache_dirs=[ach_dir],
        registry_reader=reg,
        env=env,
    )
    assert resolved_archive == archive_file
    assert meta is None
    archive_data = read_ubisoft_archive_in_memory(resolved_archive)
    assert archive_data.ids == ("1",)
    assert archive_data.pick_text("1", "display_name") == "Viva Libertad"


def _build_lutris_6999_nested_vdat(
    *,
    key_id_hex: str = "0640adc5590d47b6a556f0d2e5dcd4e0",
    ciphertext: Optional[bytes] = None,
) -> bytes:
    """Construct real-world Ubisoft Connect nested Protobuf `.vdat` (Lutris #6999 wire layout).

    Outer `field 1` -> `field 1` (74-byte AEAD header `0a 4a`) -> `field 2` (68-byte AEAD params
    `12 44` containing 32-char hex key ID, 12-byte IV, 16-byte auth tag at depth 3) +
    `field 2` (> 8 KiB high-entropy AEAD ciphertext).
    """
    nonce = _deterministic_high_entropy_bytes(12, b"lutris6999-iv")
    auth_tag = _deterministic_high_entropy_bytes(16, b"lutris6999-tag")
    body = (
        ciphertext
        if ciphertext is not None
        else _deterministic_high_entropy_bytes(20 * 1024, b"lutris6999-ciphertext")
    )

    aead_params = (
        _pb_field_varint(1, 1)
        + _pb_field_bytes(2, key_id_hex.encode("ascii"))
        + _pb_field_bytes(3, nonce)
        + _pb_field_bytes(4, auth_tag)
    )
    assert len(aead_params) == 0x44  # 68 bytes (`12 44`)

    aead_header = (
        _pb_field_varint(1, 1)
        + _pb_field_bytes(2, aead_params)
        + _pb_field_varint(3, 1)
    )
    assert len(aead_header) == 0x4A  # 74 bytes (`0a 4a`)

    inner_container = _pb_field_bytes(1, aead_header) + _pb_field_bytes(2, body)
    return _pb_field_bytes(1, inner_container)


def test_real_world_nested_protobuf_vdat_lutris_6999_layout(tmp_path: Path) -> None:
    real_vdat = _build_lutris_6999_nested_vdat()
    assert real_vdat[0] == 0x0A
    # Confirm first 4 bytes interpreted as uint32 LE/BE exceed 8192 (the exact failure trigger)
    assert struct.unpack_from("<I", real_vdat, 0)[0] > 8192
    assert struct.unpack_from(">I", real_vdat, 0)[0] > 8192

    assert is_encrypted_vdat_bytes(real_vdat) is True
    assert parse_ubisoft_configurations_bytes(real_vdat) == []

    # Same nested header with zero-entropy payload must NOT pass as valid AEAD ciphertext
    zero_payload_vdat = _build_lutris_6999_nested_vdat(ciphertext=b"\x00" * (20 * 1024))
    assert is_encrypted_vdat_bytes(zero_payload_vdat) is False

    vdat_file = tmp_path / "configurations.vdat"
    vdat_file.write_bytes(real_vdat)
    status = inspect_ubisoft_configurations(candidate_paths=[vdat_file])
    assert status.path == vdat_file
    assert status.format == "vdat_encrypted"
    assert status.diagnostic_code == UBISOFT_CONFIG_VDAT_ENCRYPTED
    assert status.blocks == ()


def test_legacy_protobuf_framed_configurations_extracts_metadata_and_coexists_with_yaml(
    tmp_path: Path,
) -> None:
    yaml_fc6 = (
        "version: 2.0\n"
        "root:\n"
        '  name: "Far Cry 6"\n'
        '  display_name: "Far Cry 6"\n'
        "  achievements: cache/achievements/5266_fc6hash.zip\n"
        "  start_game:\n"
        "    online:\n"
        "      executables:\n"
        "        - path:\n"
        "            relative: bin/FarCry6.exe\n"
    )
    yaml_valhalla = (
        "version: 2.0\n"
        "root:\n"
        "  name: Steam\n"
        '  game_identifier: "Assassin\'s Creed Valhalla"\n'
        "  space_id: 22089200-1111-2222-3333-444455556666\n"
        "  achievements: 13504_valhallahash\n"
        "  executables:\n"
        "    - relative: ACValhalla.exe\n"
        "    - relative: ACValhalla_Plus.exe\n"
    )

    rec1 = (
        _pb_field_varint(1, 5266)
        + _pb_field_bytes(2, yaml_fc6.encode("utf-8"))
        + _pb_field_bytes(3, b"6588c564-52d7-4f88-901c-775229110c4d")
        + _pb_field_bytes(4, b"bin_plus/FarCry6_trial.exe")
    )
    rec2 = _pb_field_varint(1, 13504) + _pb_field_bytes(2, yaml_valhalla.encode("utf-8"))
    framed_blob = _pb_field_bytes(1, rec1) + _pb_field_bytes(1, rec2)

    blocks = parse_ubisoft_configurations_bytes(framed_blob)
    assert len(blocks) == 2

    fc6_blk = blocks[0]
    assert fc6_blk.uplay_id == "5266"
    assert fc6_blk.space_id == "6588c564-52d7-4f88-901c-775229110c4d"
    assert fc6_blk.normalized_achievements_spec == "fc6hash"
    assert fc6_blk.executables == ("bin/FarCry6.exe", "bin_plus/FarCry6_trial.exe")
    assert fc6_blk.title == "Far Cry 6"

    val_blk = blocks[1]
    assert val_blk.uplay_id == "13504"
    assert val_blk.space_id == "22089200-1111-2222-3333-444455556666"
    assert val_blk.normalized_achievements_spec == "valhallahash"
    assert val_blk.executables == ("ACValhalla.exe", "ACValhalla_Plus.exe")

    merged = resolve_configurations_metadata_for_spec("5266_fc6hash.zip", blocks)
    assert merged is not None
    assert merged.uplay_id == "5266"
    assert merged.space_id == "6588c564-52d7-4f88-901c-775229110c4d"
    assert "bin/FarCry6.exe" in merged.executables

    cfg_file = tmp_path / "configurations"
    cfg_file.write_bytes(framed_blob)
    status = inspect_ubisoft_configurations(candidate_paths=[cfg_file])
    assert status.format == "legacy"
    assert status.diagnostic_code is None
    assert len(status.blocks) == 2
    assert merge_config_blocks(status.blocks[:1]) is not None


def test_select_system_proxy_dll_priority_collisions_and_pe_arch(tmp_path: Path) -> None:
    assert SYSTEM_PROXY_DLL_PRIORITY == (
        "version.dll",
        "dinput8.dll",
        "dsound.dll",
        "winmm.dll",
    )

    game_dir = tmp_path / "GameX64"
    game_dir.mkdir()
    exe_x64 = game_dir / "FarCry6.exe"
    exe_x64.write_bytes(
        _build_synthetic_pe(
            arch="x64",
            is_dll=False,
            static_imports={
                "KERNEL32.dll": ["ExitProcess"],
                "WINMM.dll": ["timeGetTime"],
                "DSOUND.dll": ["DirectSoundCreate8"],
                "DINPUT8.dll": ["DirectInput8Create"],
                "VERSION.dll": ["GetFileVersionInfoSizeW"],
                "uplay_r1_loader64.dll": ["UPLAY_ACH_EarnAchievement"],
            },
        )
    )

    # Ensure existing can_sideload_version_iat_hook remains intact
    ok_iat, ach_fns = can_sideload_version_iat_hook(exe_x64)
    assert ok_iat is True
    assert ach_fns == ["UPLAY_ACH_EarnAchievement"]

    # 1. Clean folder -> picks version.dll first
    sel0 = select_system_proxy_dll(exe_x64)
    assert sel0.selected_dll == "version.dll"
    assert sel0.arch == "x64"
    assert sel0.imported_candidates == ("version.dll", "dinput8.dll", "dsound.dll", "winmm.dll")
    assert sel0.collisions == ()

    # 2. Collide version.dll -> skips to dinput8.dll
    (game_dir / "version.dll").write_bytes(b"EXISTING_MOD_PROXY")
    sel1 = select_system_proxy_dll(exe_x64)
    assert sel1.selected_dll == "dinput8.dll"
    assert sel1.arch == "x64"
    assert sel1.collisions == ("version.dll",)

    # 3. Collide dinput8.dll -> skips to dsound.dll
    (game_dir / "dinput8.dll").write_bytes(b"EXISTING_DINPUT8_MOD")
    sel2 = select_system_proxy_dll(exe_x64)
    assert sel2.selected_dll == "dsound.dll"
    assert sel2.collisions == ("version.dll", "dinput8.dll")

    # 4. Collide dsound.dll -> skips to winmm.dll
    (game_dir / "dsound.dll").write_bytes(b"EXISTING_DSOUND_MOD")
    sel3 = select_system_proxy_dll(exe_x64)
    assert sel3.selected_dll == "winmm.dll"
    assert sel3.collisions == ("version.dll", "dinput8.dll", "dsound.dll")

    # 5. Collide winmm.dll -> all candidates exhausted -> selected_dll is None
    (game_dir / "winmm.dll").write_bytes(b"EXISTING_WINMM_MOD")
    sel4 = select_system_proxy_dll(exe_x64)
    assert sel4.selected_dll is None
    assert sel4.arch == "x64"
    assert sel4.collisions == ("version.dll", "dinput8.dll", "dsound.dll", "winmm.dll")

    # 6. Verify 32-bit x86 EXE header detection and custom exe_dir override
    dir_x86 = tmp_path / "GameX86"
    alt_dir = tmp_path / "AltCheckDir"
    dir_x86.mkdir()
    alt_dir.mkdir()
    exe_x86 = dir_x86 / "ACBF.exe"
    exe_x86.write_bytes(
        _build_synthetic_pe(
            arch="x86",
            is_dll=False,
            static_imports={
                "KERNEL32.dll": ["ExitProcess"],
                "WINMM.dll": ["timeBeginPeriod"],
            },
        )
    )
    sel_x86 = select_system_proxy_dll(exe_x86, exe_dir=alt_dir)
    assert sel_x86.selected_dll == "winmm.dll"
    assert sel_x86.arch == "x86"
    assert sel_x86.imported_candidates == ("winmm.dll",)
    assert sel_x86.collisions == ()


def test_detect_emulator_save_sources_synthetic_dirs_and_readonly_registry(tmp_path: Path) -> None:
    docs_dir = tmp_path / "Documents"
    appdata_dir = tmp_path / "AppDataRoaming"
    docs_dir.mkdir()
    appdata_dir.mkdir()

    empty_reg = _FakeReadOnlyRegistry()
    rep_empty = detect_emulator_save_sources(
        documents_dir=docs_dir,
        appdata_root=appdata_dir,
        registry_reader=empty_reg,
    )
    assert rep_empty.rune_uplay_detected is False
    assert rep_empty.rune_achievements_detected is False
    assert rep_empty.goldberg_uplay_detected is False
    assert rep_empty.r1_uplay_detected is False
    assert rep_empty.lumaplay_detected is False

    # Populate synthetic RUNE, Goldberg UplayEmu, R1 UplayEmu, and LumaPlay Registry
    rune_ach = docs_dir / "RUNE" / "Ubisoft Connect" / "achievements"
    gb_saves = appdata_dir / "Goldberg UplayEmu Saves"
    r1_saves = appdata_dir / "R1 UplayEmu Saves"
    rune_ach.mkdir(parents=True)
    gb_saves.mkdir(parents=True)
    r1_saves.mkdir(parents=True)

    populated_reg = _FakeReadOnlyRegistry(
        subkeys={
            ("HKCU", "Software"): ["LumaPlay"],
            ("HKCU", r"Software\LumaPlay"): ["c91c91c9-1c91-c91c-91c9-1c91c91c91c9"],
        }
    )
    rep_found = detect_emulator_save_sources(
        documents_dir=docs_dir,
        appdata_root=appdata_dir,
        registry_reader=populated_reg,
    )
    assert rep_found.rune_uplay_detected is True
    assert rep_found.rune_achievements_detected is True
    assert rep_found.rune_uplay_dir == docs_dir / "RUNE" / "Ubisoft Connect"
    assert rep_found.rune_achievements_dir == rune_ach
    assert rep_found.goldberg_uplay_detected is True
    assert rep_found.goldberg_uplay_dir == gb_saves
    assert rep_found.r1_uplay_detected is True
    assert rep_found.r1_uplay_dir == r1_saves
    assert rep_found.lumaplay_detected is True
    as_dict = rep_found.to_dict()
    assert as_dict["rune_uplay"]["detected"] is True
    assert as_dict["lumaplay"]["detected"] is True


def test_scan_game_folder_flags_pe_arch_mismatch_both_directions(tmp_path: Path) -> None:
    assert "uplay_r164.dll" in R1_DLLS
    assert "uplay_r2_loader.dll" in R2_DLLS

    mini_db = {
        "games": [
            {
                "slug": "synthetic_32",
                "name": "Synthetic 32-bit Game",
                "exe": "Game32.exe",
                "arch": "x86",
                "uplay_ids": ["1001"],
                "steam_appid": "100100",
            },
            {
                "slug": "synthetic_64",
                "name": "Synthetic 64-bit Game",
                "exe": "Game64.exe",
                "arch": "x64",
                "uplay_ids": ["1002"],
                "steam_appid": "100200",
            },
        ]
    }

    # Case 1: 32-bit (x86) EXE paired with 64-bit (x64) upc_r2_loader64.dll
    dir_32_with_64 = tmp_path / "Mismatch32Exe64Dll"
    dir_32_with_64.mkdir()
    (dir_32_with_64 / "Game32.exe").write_bytes(_build_synthetic_pe(arch="x86", is_dll=False))
    (dir_32_with_64 / "upc_r2_loader64.dll").write_bytes(_build_synthetic_pe(arch="x64", is_dll=True))

    res1 = scan_game_folder(dir_32_with_64, mini_db)
    assert res1.arch == "x86"
    assert res1.uplay_gen == "R2"
    assert any(
        "PE architecture mismatch" in note
        and "Game32.exe is x86" in note
        and "upc_r2_loader64.dll is x64" in note
        for note in res1.notes
    )

    # Case 2: 64-bit (x64) EXE paired with 32-bit (x86) upc_r2_loader64.dll & uplay_r2_loader.dll
    dir_64_with_32 = tmp_path / "Mismatch64Exe32Dll"
    dir_64_with_32.mkdir()
    (dir_64_with_32 / "Game64.exe").write_bytes(_build_synthetic_pe(arch="x64", is_dll=False))
    (dir_64_with_32 / "upc_r2_loader64.dll").write_bytes(_build_synthetic_pe(arch="x86", is_dll=True))
    (dir_64_with_32 / "uplay_r2_loader.dll").write_bytes(_build_synthetic_pe(arch="x86", is_dll=True))

    res2 = scan_game_folder(dir_64_with_32, mini_db)
    assert res2.arch == "x64"
    assert res2.uplay_gen == "R2"
    assert any(
        "PE architecture mismatch" in note
        and "Game64.exe is x64" in note
        and "upc_r2_loader64.dll is x86" in note
        for note in res2.notes
    )
    assert any(
        "PE architecture mismatch" in note
        and "Game64.exe is x64" in note
        and "uplay_r2_loader.dll is x86" in note
        for note in res2.notes
    )

    # Case 3: Matching 64-bit EXE + 64-bit uplay_r164.dll -> no PE mismatch warning
    dir_ok = tmp_path / "Matching64"
    dir_ok.mkdir()
    (dir_ok / "Game64.exe").write_bytes(_build_synthetic_pe(arch="x64", is_dll=False))
    (dir_ok / "uplay_r164.dll").write_bytes(_build_synthetic_pe(arch="x64", is_dll=True))

    res3 = scan_game_folder(dir_ok, mini_db)
    assert res3.arch == "x64"
    assert res3.uplay_gen == "R1"
    assert not any("PE architecture mismatch" in note for note in res3.notes)


def test_early_exit_and_vdat_diagnostics_bundle(tmp_path: Path) -> None:
    # Direct helper checks
    hint = diagnose_early_exit(1.25, "")
    assert hint is not None
    assert hint.startswith("EARLY_EXIT_BEFORE_ATTACH:")

    # Silent when DLL loaded: is present or duration >= 3.0s or None
    assert (
        diagnose_early_exit(
            1.25,
            "[2026-12-20 12:00:00][R2-x64] DLL loaded: Self=upc_r2_loader64.dll | Base=0x180000000\n",
        )
        is None
    )
    assert diagnose_early_exit(3.0, "") is None
    assert diagnose_early_exit(12.5, "") is None
    assert diagnose_early_exit(None, "") is None

    # End-to-end export_diagnostic_bundle verification
    game_dir = tmp_path / "FarCry6"
    game_dir.mkdir()
    (game_dir / "FarCry6.exe").write_bytes(
        _build_synthetic_pe(
            arch="x64",
            is_dll=False,
            static_imports={
                "KERNEL32.dll": ["ExitProcess"],
                "upc_r2_loader64.dll": ["UPC_Init", "UPC_AchievementUnlock"],
            },
        )
    )

    vdat_path = tmp_path / "configurations.vdat"
    vdat_path.write_bytes(_build_synthetic_vdat())

    gse_dir = tmp_path / "gse"
    gb_dir = tmp_path / "gb"
    gse_dir.mkdir()
    gb_dir.mkdir()

    zip_early = tmp_path / "bundle_early_vdat.zip"
    export_diagnostic_bundle(
        zip_early,
        game_entry={
            "slug": "far_cry_6",
            "name": "Far Cry 6",
            "steam_appid": "2369390",
            "uplay_ids": ["5266"],
        },
        game_dir=game_dir,
        manifest_path=tmp_path / "no_manifest.json",
        gse_saves_root=gse_dir,
        goldberg_saves_root=gb_dir,
        last_session_duration_sec=0.85,
        ubisoft_config_paths=[vdat_path],
    )

    with zipfile.ZipFile(zip_early, "r") as zf:
        assert set(zf.namelist()) <= {
            "summary.txt",
            "ubisoft_ach_hub.log",
            "uplay_ach_debug.log",
            "uplay_ach_map.ini",
            "rollback_manifest.json",
        }
        summary = zf.read("summary.txt").decode("utf-8")
        assert "EARLY_EXIT_BEFORE_ATTACH:" in summary
        assert "UBISOFT_CONFIG_VDAT_ENCRYPTED:" in summary

    # Now verify both flags stay silent when DLL attached and legacy configurations is readable
    (game_dir / "uplay_ach_debug.log").write_text(
        "[2026-12-20 12:05:00][R2-x64] DLL loaded: Self=upc_r2_loader64.dll | Base=0x180000000\n"
        "[2026-12-20 12:05:01][R2-x64] UPC_Init called -> Version=1 | ProductId=5266\n",
        encoding="utf-8",
    )
    legacy_cfg = tmp_path / "configurations"
    legacy_cfg.write_text(
        "version: 2.0\nroot:\n  name: Far Cry 6\n  achievements: 5266_fc6\n",
        encoding="utf-8",
    )
    zip_attached = tmp_path / "bundle_attached.zip"
    export_diagnostic_bundle(
        zip_attached,
        game_entry={
            "slug": "far_cry_6",
            "name": "Far Cry 6",
            "steam_appid": "2369390",
            "uplay_ids": ["5266"],
        },
        game_dir=game_dir,
        manifest_path=tmp_path / "no_manifest.json",
        gse_saves_root=gse_dir,
        goldberg_saves_root=gb_dir,
        last_session_duration_sec=1.50,
        ubisoft_config_paths=[legacy_cfg, vdat_path],
    )
    with zipfile.ZipFile(zip_attached, "r") as zf:
        summary_ok = zf.read("summary.txt").decode("utf-8")
        assert "EARLY_EXIT_BEFORE_ATTACH" not in summary_ok
        assert "UBISOFT_CONFIG_VDAT_ENCRYPTED" not in summary_ok


def test_games_db_readonly_canonical_mappings() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    db_path = repo_root / "games_db.json"
    raw = json.loads(db_path.read_text(encoding="utf-8"))
    games: Sequence[dict] = raw["games"]

    def _find_by_uplay_id(uid: str) -> Optional[dict]:
        for entry in games:
            if uid in [str(x) for x in entry.get("uplay_ids", [])]:
                return entry
        return None

    fc6 = _find_by_uplay_id("5266")
    assert fc6 is not None
    assert "5266" in fc6["uplay_ids"]
    assert str(fc6.get("steam_appid", "")).strip() != ""

    valhalla = _find_by_uplay_id("13504")
    assert valhalla is not None
    assert "13504" in valhalla["uplay_ids"]
    assert str(valhalla.get("steam_appid")) == "2208920"

    watch_dogs = _find_by_uplay_id("274")
    assert watch_dogs is not None
    assert "274" in watch_dogs["uplay_ids"]
    assert str(watch_dogs.get("steam_appid")) == "243470"
