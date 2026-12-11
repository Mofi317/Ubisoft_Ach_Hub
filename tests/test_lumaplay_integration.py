"""Unit tests for LumaPlay PE integration, clean loader selection, INI generation, rollback, and log parser."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from adapters.lumaplay import (
    LumaPlayAdapter,
    deploy_lumaplay_runtime,
    generate_lumaplay_ini,
    parse_lumaplay_log,
    resolve_primary_uplay_id,
    rollback_lumaplay_deployment,
    select_clean_loader,
)
from core.pe_detector import (
    PROFILE_R1_2011_ORBIT,
    PROFILE_R1_2013,
    PROFILE_R1_2018,
    inspect_exe_imports,
)
from core.runtime_paths import PROJECT_ROOT, RuntimePaths
from tests.test_pe_detector import _build_synthetic_pe


def _make_clean_loader_bytes(arch: str, exports: list[str]) -> bytes:
    return _build_synthetic_pe(
        arch=arch,
        is_dll=True,
        static_imports={"KERNEL32.dll": ["LoadLibraryW"], "ADVAPI32.dll": ["RegOpenKeyExW"]},
        exports=exports,
        cert_signer="Ubisoft Entertainment SA",
    )


def _make_valid_ubiapi_bytes(arch: str, export_count: int = 136) -> bytes:
    internal = "uplay_r1.dll" if arch == "x86" else "uplay_r164.dll"
    return _build_synthetic_pe(
        arch=arch,
        is_dll=True,
        static_imports={"KERNEL32.dll": ["GetProcAddress"], "ADVAPI32.dll": ["RegCloseKey"]},
        exports=[f"UPLAY_Api_{i:03d}" for i in range(export_count)],
        version_strings={"InternalName": internal, "CompanyName": "Ubisoft"},
        cert_signer="Ubisoft Entertainment Sweden AB",
    )


def _populate_clean_runtime(root: Path) -> RuntimePaths:
    rp = RuntimePaths.from_root(root)
    rp.ensure_layout()

    # Clean versioned x86 R1 loaders
    rp.loader_path("R1", "x86", "2011").write_bytes(
        _make_clean_loader_bytes("x86", ["UPLAY_Init", "UPLAY_ACH_Write", "UPLAY_Quit"])
    )
    rp.loader_path("R1", "x86", "2013").write_bytes(
        _make_clean_loader_bytes(
            "x86",
            ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Release", "UPLAY_Quit"],
        )
    )
    rp.loader_path("R1", "x86", "2018").write_bytes(
        _make_clean_loader_bytes(
            "x86",
            ["UPLAY_Start", "UPLAY_StartCN", "UPLAY_ACH_EarnAchievement", "UPLAY_WIN_GetActions", "UPLAY_Quit"],
        )
    )
    # Clean x64 R1 loader
    rp.loader_path("R1", "x64").write_bytes(
        _make_clean_loader_bytes(
            "x64",
            ["UPLAY_Start", "UPLAY_ACH_EarnAchievement", "UPLAY_WIN_GetActions", "UPLAY_Quit"],
        )
    )

    # Valid UbiAPI.dll + LumaPlay binaries for x86 and x64
    for arch in ("x86", "x64"):
        files = rp.lumaplay_files(arch)
        files["ubiapi"].write_bytes(_make_valid_ubiapi_bytes(arch))
        files["exe"].write_bytes(_build_synthetic_pe(arch=arch, is_dll=False))
        files["dll"].write_bytes(_build_synthetic_pe(arch=arch, is_dll=True))

    return rp


class TestLumaPlayIntegration(unittest.TestCase):
    @staticmethod
    def _load_games_db() -> dict:
        return json.loads((PROJECT_ROOT / "games_db.json").read_text(encoding="utf-8"))

    def test_auto_select_clean_loader_2011_2013_2018_x64_and_100_percent_export_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rp = _populate_clean_runtime(root)
            exes_dir = root / "exes"
            exes_dir.mkdir()

            # 1. 2011 orbit -> uplay_r1_loader_2011.dll
            exe_2011 = exes_dir / "ACRSP.exe"
            exe_2011.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    static_imports={
                        "ubiorbitapi_r2_loader.dll": ["OrbitStart"],
                        "uplay_r1_loader.dll": ["UPLAY_Init", "UPLAY_ACH_Write", "UPLAY_Quit"],
                    },
                )
            )
            sel_2011 = select_clean_loader(inspect_exe_imports(exe_2011), runtime_paths=rp)
            self.assertTrue(sel_2011.ok, sel_2011.reasons)
            self.assertEqual(sel_2011.profile, PROFILE_R1_2011_ORBIT)
            self.assertEqual(sel_2011.variant, "2011")
            self.assertEqual(sel_2011.source_loader, rp.loader_path("R1", "x86", "2011"))

            # 2. 2013 -> uplay_r1_loader_2013.dll
            exe_2013 = exes_dir / "AC4BFSP.exe"
            exe_2013.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    static_imports={
                        "uplay_r1_loader.dll": ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Release"],
                    },
                )
            )
            sel_2013 = select_clean_loader(inspect_exe_imports(exe_2013), runtime_paths=rp)
            self.assertTrue(sel_2013.ok, sel_2013.reasons)
            self.assertEqual(sel_2013.profile, PROFILE_R1_2013)
            self.assertEqual(sel_2013.variant, "2013")

            # 3. 2018 -> uplay_r1_loader_2018.dll
            exe_2018 = exes_dir / "Game2018.exe"
            exe_2018.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    static_imports={
                        "uplay_r1_loader.dll": ["UPLAY_Start", "UPLAY_WIN_GetActions"],
                    },
                )
            )
            sel_2018 = select_clean_loader(inspect_exe_imports(exe_2018), runtime_paths=rp)
            self.assertTrue(sel_2018.ok, sel_2018.reasons)
            self.assertEqual(sel_2018.profile, PROFILE_R1_2018)
            self.assertEqual(sel_2018.variant, "2018")

            # 4. x64 -> uplay_r1_loader64.dll
            exe_x64 = exes_dir / "ACOdyssey.exe"
            exe_x64.write_bytes(
                _build_synthetic_pe(
                    arch="x64",
                    static_imports={"uplay_r1_loader64.dll": ["UPLAY_Start", "UPLAY_WIN_GetActions"]},
                )
            )
            sel_x64 = select_clean_loader(inspect_exe_imports(exe_x64), runtime_paths=rp)
            self.assertTrue(sel_x64.ok, sel_x64.reasons)
            self.assertEqual(sel_x64.variant, "x64")
            self.assertEqual(sel_x64.target_loader_name, "uplay_r1_loader64.dll")

            # 5. Missing required UPLAY_* export -> MUST fail before copy
            exe_missing = exes_dir / "NeedsExtraExport.exe"
            exe_missing.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    static_imports={
                        "uplay_r1_loader.dll": ["UPLAY_Startup", "UPLAY_SOME_MISSING_EXPORT"],
                    },
                )
            )
            sel_fail = select_clean_loader(inspect_exe_imports(exe_missing), runtime_paths=rp)
            self.assertFalse(sel_fail.ok)
            self.assertEqual(sel_fail.missing_exports, ["UPLAY_SOME_MISSING_EXPORT"])

    def test_deploy_and_rollback_with_ac4_black_flag_ini_and_flags(self) -> None:
        db = self._load_games_db()
        ac4 = next(g for g in db["games"] if g["slug"] == "ac4_black_flag")
        self.assertEqual(resolve_primary_uplay_id(ac4), "273")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rp = _populate_clean_runtime(root)
            game_dir = root / "AC4"
            game_dir.mkdir()
            (game_dir / "AC4BFSP.exe").write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    static_imports={
                        "uplay_r1_loader.dll": ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Release"],
                    },
                )
            )
            # Pre-existing cracked unsigned loader in game folder (should be backed up!)
            cracked_bytes = _build_synthetic_pe(
                arch="x86",
                is_dll=True,
                static_imports={"KERNEL32.dll": ["LoadLibraryW"]},
                exports=["UPLAY_Startup"],
                cert_signer=None,
            )
            existing_loader = game_dir / "uplay_r1_loader.dll"
            existing_loader.write_bytes(cracked_bytes)

            adapter = LumaPlayAdapter(use_event_watcher=False)
            report = adapter.prepare_deployment(
                ac4,
                game_dir,
                runtime_paths=rp,
                backup_root=root / "backups",
            )
            self.assertTrue(report.ok, report.errors)
            self.assertEqual(report.uplay_game_id, "273")
            self.assertIsNotNone(report.ubiapi_validation)
            assert report.ubiapi_validation is not None
            self.assertTrue(report.ubiapi_validation.valid)

            # Verify loader was replaced with clean 2013 loader and backup created
            self.assertEqual(
                existing_loader.read_bytes(),
                rp.loader_path("R1", "x86", "2013").read_bytes(),
            )
            self.assertGreaterEqual(len(report.backups), 1)

            # Verify LumaPlay_x86.exe beside game EXE, and LumaPlayFiles/{UbiAPI.dll, LumaPlay_x86.dll, LumaPlay.ini}
            lp_dir = game_dir / "LumaPlayFiles"
            self.assertTrue((game_dir / "LumaPlay_x86.exe").is_file())
            self.assertEqual(report.launcher_exe, game_dir / "LumaPlay_x86.exe")
            self.assertTrue((lp_dir / "UbiAPI.dll").is_file())
            self.assertTrue((lp_dir / "LumaPlay_x86.dll").is_file())
            ini_text = (lp_dir / "LumaPlay.ini").read_text(encoding="utf-8")
            self.assertIn("[LumaPlay]", ini_text)
            self.assertIn("GameExe = AC4BFSP.exe", ini_text)
            self.assertIn("OfflineMode = 0", ini_text)
            self.assertIn("GenerateAchievementReportOnExit = 0", ini_text)
            self.assertIn("LogFile = 1", ini_text)
            self.assertIn("UplayGameID = 273", ini_text)
            self.assertNotIn("UplayGameID = 437", ini_text)
            self.assertIn("[BlackFlag]", ini_text)
            self.assertIn("DecryptedSaveFiles = 1", ini_text)

            # Rollback must restore original cracked loader bytes and delete newly created files
            rb_errors = rollback_lumaplay_deployment(report)
            self.assertEqual(rb_errors, [])
            self.assertEqual(existing_loader.read_bytes(), cracked_bytes)
            self.assertFalse((game_dir / "LumaPlay_x86.exe").exists())
            self.assertFalse((lp_dir / "UbiAPI.dll").exists())
            self.assertFalse((lp_dir / "LumaPlay.ini").exists())

    def test_deploy_aborts_when_runtime_ubiapi_is_invalid(self) -> None:
        db = self._load_games_db()
        ac4 = next(g for g in db["games"] if g["slug"] == "ac4_black_flag")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rp = _populate_clean_runtime(root)
            # Corrupt runtime UbiAPI.dll with wrong InternalName (a loader DLL instead of uplay_r1.dll)
            rp.lumaplay_files("x86")["ubiapi"].write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    is_dll=True,
                    exports=[f"UPLAY_F_{i:03d}" for i in range(106)],
                    version_strings={"InternalName": "Uplay API r1 loader"},
                    cert_signer="Ubisoft Entertainment Sweden AB",
                )
            )
            game_dir = root / "AC4"
            game_dir.mkdir()
            (game_dir / "AC4BFSP.exe").write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    static_imports={"uplay_r1_loader.dll": ["UPLAY_Startup", "UPLAY_Release"]},
                )
            )
            orig_marker = b"DO_NOT_TOUCH_LOADER"
            (game_dir / "uplay_r1_loader.dll").write_bytes(orig_marker)

            report = deploy_lumaplay_runtime(
                ac4,
                game_dir,
                runtime_paths=rp,
                backup_root=root / "backups",
            )
            self.assertFalse(report.ok)
            self.assertTrue(any("UbiAPI.dll" in e for e in report.errors))
            # Zero mutations to game folder when validation fails
            self.assertEqual((game_dir / "uplay_r1_loader.dll").read_bytes(), orig_marker)
            self.assertFalse((game_dir / "LumaPlayFiles").exists())

    def test_generate_lumaplay_ini_non_blackflag_uses_primary_id(self) -> None:
        db = self._load_games_db()
        odyssey = next(g for g in db["games"] if g["slug"] == "ac_odyssey")
        ini = generate_lumaplay_ini(odyssey, extra_sections={"Custom": {"Offline": "1"}})
        self.assertIn("UplayGameID = 5059", ini)
        self.assertNotIn("5092", ini)
        self.assertNotIn("[BlackFlag]", ini)
        self.assertIn("[Custom]\nOffline = 1", ini)

    def test_post_launch_lumaplay_log_parser(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lp_dir = Path(tmp) / "LumaPlayFiles"
            lp_dir.mkdir()
            ini_path = lp_dir / "LumaPlay.ini"
            ini_path.write_text("[Game]\nUplayGameID = 273\n", encoding="utf-8")

            # 1. Healthy log
            good_log = lp_dir / "LumaPlay_ok.log"
            good_log.write_text(
                "\n".join(
                    [
                        "[01:00:00] UPLAY_Startup(273, 0, 0)",
                        "[01:00:01] UPLAY_GetNextEvent -> OK",
                        "[01:05:10] UPLAY_ACH_EarnAchievement(45)",
                        "[01:10:00] UPLAY_Quit()",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            adapter = LumaPlayAdapter(use_event_watcher=False)
            ok_rep = adapter.diagnose_log(good_log, ini_path=ini_path)
            self.assertTrue(ok_rep.healthy, ok_rep.issues)
            self.assertEqual(ok_rep.observed_uplay_id, "273")
            self.assertEqual(ok_rep.expected_uplay_id, "273")
            self.assertFalse(ok_rep.uplay_id_mismatch)
            self.assertFalse(ok_rep.bad_ubiapi_suspected)
            self.assertFalse(ok_rep.missing_uplay_quit)
            self.assertTrue(ok_rep.has_uplay_quit)

            # 2. Mismatched UplayID (437 vs 273) + bad UbiAPI.dll + crash (missing UPLAY_Quit)
            bad_log = lp_dir / "LumaPlay.log"
            bad_log.write_text(
                "\n".join(
                    [
                        "[01:00:00] UPLAY_Startup(437, 0, 0)",
                        "[01:00:01] UPLAY_GetNextEvent()",
                        "[01:00:01] UPLAY_GetLastError() -> 1",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            # Sibling LumaPlay.ini auto-discovered when ini_path omitted
            bad_rep = parse_lumaplay_log(bad_log)
            self.assertFalse(bad_rep.healthy)
            self.assertEqual(bad_rep.observed_uplay_id, "437")
            self.assertEqual(bad_rep.expected_uplay_id, "273")
            self.assertTrue(bad_rep.uplay_id_mismatch)
            self.assertTrue(bad_rep.bad_ubiapi_suspected)
            self.assertEqual(bad_rep.get_last_error_after_next_event_lines, [3])
            self.assertTrue(bad_rep.missing_uplay_quit)
            self.assertFalse(bad_rep.has_uplay_quit)
            self.assertEqual(len(bad_rep.issues), 3)

            # 3. Missing log file
            missing_rep = parse_lumaplay_log(lp_dir / "missing.log", ini_path=ini_path)
            self.assertFalse(missing_rep.exists)
            self.assertFalse(missing_rep.healthy)

            # 4. Real LumaPlay arrow-style log format (UPLAY_Startup --> UplayID --> 273)
            arrow_log = lp_dir / "LumaPlay_arrow.log"
            arrow_log.write_text(
                "\n".join(
                    [
                        "2026-12-8 10:47:48 UPLAY_Startup --> UplayID --> 273 --> BuildID --> 0",
                        "2026-12-8 10:50:00 UPLAY_Quit",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            arrow_rep = parse_lumaplay_log(arrow_log, ini_path=ini_path)
            self.assertTrue(arrow_rep.healthy, arrow_rep.issues)
            self.assertEqual(arrow_rep.observed_uplay_id, "273")

    def test_deploy_stub_exe_with_companion_engine_dll_fc64(self) -> None:
        db = self._load_games_db()
        fc4 = next(g for g in db["games"] if g["slug"] == "far_cry_4")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rp = _populate_clean_runtime(root)
            game_dir = root / "FarCry4"
            bin_dir = game_dir / "bin"
            bin_dir.mkdir(parents=True)

            # Support helper EXE at root should be ignored in favor of bin/FarCry4.exe
            (game_dir / "GDFInstall.exe").write_bytes(
                _build_synthetic_pe(arch="x86", static_imports={"KERNEL32.dll": ["ExitProcess"]}) + b"\x00" * 4096
            )
            # Small launcher stub without direct Uplay imports
            (bin_dir / "FarCry4.exe").write_bytes(
                _build_synthetic_pe(arch="x64", static_imports={"KERNEL32.dll": ["LoadLibraryW"]})
            )
            # Companion engine DLL holding the real uplay_r1_loader64.dll imports
            (bin_dir / "FC64.dll").write_bytes(
                _build_synthetic_pe(
                    arch="x64",
                    is_dll=True,
                    static_imports={
                        "uplay_r1_loader64.dll": ["UPLAY_Start", "UPLAY_ACH_EarnAchievement", "UPLAY_Quit"],
                    },
                )
            )

            report = deploy_lumaplay_runtime(
                fc4,
                game_dir,
                runtime_paths=rp,
                backup_root=root / "backups",
            )
            self.assertTrue(report.ok, report.errors)
            self.assertEqual(report.exe_dir, bin_dir)
            self.assertEqual(report.inspection.profile, PROFILE_R1_2018)
            self.assertTrue((bin_dir / "uplay_r1_loader64.dll").is_file())
            self.assertTrue((bin_dir / "LumaPlay_x64.exe").is_file())
            self.assertTrue((bin_dir / "LumaPlayFiles" / "UbiAPI.dll").is_file())
            ini_text = (bin_dir / "LumaPlayFiles" / "LumaPlay.ini").read_text(encoding="utf-8")
            self.assertIn("GameExe = FarCry4.exe", ini_text)
            self.assertIn("UplayGameID = 420", ini_text)

    def test_orbit_hybrid_x86_auto_fallback_when_2011_loader_lacks_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rp = _populate_clean_runtime(root)
            # Case A: Orbit + R1 importing UPLAY_Startup -> classified r1_2013 directly
            exe_startup = root / "FC3_105_Startup.exe"
            exe_startup.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    static_imports={
                        "ubiorbitapi_r2_loader.dll": ["?Update@OrbitClient@orbitclient@mg@@QAEXXZ"],
                        "uplay_r1_loader.dll": ["UPLAY_Startup", "UPLAY_ACH_EarnAchievement", "UPLAY_Quit"],
                    },
                )
            )
            sel_a = select_clean_loader(inspect_exe_imports(exe_startup), runtime_paths=rp)
            self.assertTrue(sel_a.ok, sel_a.reasons)
            self.assertEqual(sel_a.variant, "2013")

            # Case B: Orbit + R1 classified r1_2011_orbit (no UPLAY_Startup/Start) yet requires
            # UPLAY_ACH_EarnAchievement which is missing from the 3-export 2011 loader -> falls back to 2013/2018
            exe_extra = root / "OrbitHybridExtra.exe"
            exe_extra.write_bytes(
                _build_synthetic_pe(
                    arch="x86",
                    static_imports={
                        "ubiorbitapi_r2_loader.dll": ["?Update@OrbitClient@orbitclient@mg@@QAEXXZ"],
                        "uplay_r1_loader.dll": ["UPLAY_Quit", "UPLAY_ACH_EarnAchievement"],
                    },
                )
            )
            rep_extra = inspect_exe_imports(exe_extra)
            self.assertEqual(rep_extra.profile, PROFILE_R1_2011_ORBIT)
            sel_b = select_clean_loader(rep_extra, runtime_paths=rp)
            self.assertTrue(sel_b.ok, sel_b.reasons)
            self.assertIn(sel_b.variant, ("2013", "2018"))
            self.assertEqual(sel_b.missing_exports, [])

    def test_deploy_unsupported_arch_returns_error_not_assertion(self) -> None:
        db = self._load_games_db()
        ac4 = next(g for g in db["games"] if g["slug"] == "ac4_black_flag")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rp = _populate_clean_runtime(root)
            game_dir = root / "ArmGame"
            game_dir.mkdir()
            # Build a PE with an unsupported machine type (ARM64 0xAA64)
            raw = bytearray(_build_synthetic_pe(arch="x64", static_imports={"KERNEL32.dll": ["ExitProcess"]}))
            import struct as _struct

            pe_off = _struct.unpack_from("<I", raw, 0x3C)[0]
            _struct.pack_into("<H", raw, pe_off + 4, 0xAA64)
            arm_exe = game_dir / "ArmGame.exe"
            arm_exe.write_bytes(bytes(raw))

            report = deploy_lumaplay_runtime(
                ac4,
                game_dir,
                runtime_paths=rp,
                backup_root=root / "backups",
                main_exe=arm_exe,
            )
            self.assertFalse(report.ok)
            self.assertTrue(any("unsupported pe architecture" in e.lower() for e in report.errors), report.errors)


if __name__ == "__main__":
    unittest.main()
