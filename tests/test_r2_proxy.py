"""Unit tests for Universal Uplay R2 Lightweight Proxy deployment and rollback."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from core.app_logger import log_info, setup_app_logger, shutdown_app_logger
from core.pe_detector import PROFILE_UPC_R2
from core.proxy_deployer import (
    DEFAULT_PROXY_RUNTIME_DIR,
    deploy_r1_proxy,
    is_universal_proxy_dll,
    parse_proxy_log,
    rollback_r1_proxy,
)
from tests.test_pe_detector import _build_synthetic_pe


class TestUniversalR2Proxy(unittest.TestCase):
    def test_deploy_and_rollback_uplay_r2_x64_proxy(self) -> None:
        proxy64 = DEFAULT_PROXY_RUNTIME_DIR / "uplay_r2_proxy64.dll"
        if not proxy64.is_file():
            self.skipTest("Compiled uplay_r2_proxy64.dll not present")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            game_dir = root / "ScottPilgrim"
            bkp_dir = root / "backups"
            game_dir.mkdir()

            (game_dir / "Scott.exe").write_bytes(
                _build_synthetic_pe(
                    arch="x64",
                    static_imports={
                        "uplay_r2_loader64.dll": [
                            "UPC_Init",
                            "UPC_Uninit",
                            "UPC_AchievementUnlock",
                            "UPC_AchievementListGet",
                        ]
                    },
                )
            )
            orig_bytes = _build_synthetic_pe(
                arch="x64",
                is_dll=True,
                exports=["UPC_Init", "UPC_Uninit", "UPC_AchievementUnlock", "UPC_AchievementListGet"],
            )
            orig_sha = hashlib.sha256(orig_bytes).hexdigest()
            (game_dir / "uplay_r2_loader64.dll").write_bytes(orig_bytes)

            game = {
                "slug": "scott_pilgrim_ce",
                "name": "Scott Pilgrim vs. The World: Complete Edition",
                "steam_appid": "2215260",
                "key_prefix": "ScottPilgrim_Ach_",
                "achievements": {
                    "1": {"api": "ScottPilgrim_Ach_1", "name": "New Challenger", "desc": "Defeat Matthew Patel."},
                    "3": {"api": "ScottPilgrim_Ach_3", "name": "Dirty Trick", "desc": "Throw object."},
                },
            }

            report = deploy_r1_proxy(
                game=game,
                game_dir=game_dir,
                backup_root=bkp_dir,
                write_gse=True,
                write_goldberg=False,
                dry_run=False,
            )
            self.assertTrue(report.ok, report.errors)
            self.assertEqual(report.errors, [])
            self.assertEqual(report.warnings, [])
            self.assertEqual(report.arch, "x64")
            self.assertEqual(report.inspection.profile, PROFILE_UPC_R2)
            self.assertEqual(report.target_loader_path, game_dir / "uplay_r2_loader64.dll")
            self.assertEqual(report.orig_loader_path, game_dir / "uplay_r2_orig64.dll")
            self.assertTrue(is_universal_proxy_dll(game_dir / "uplay_r2_loader64.dll"))
            self.assertEqual(
                hashlib.sha256((game_dir / "uplay_r2_orig64.dll").read_bytes()).hexdigest(),
                orig_sha,
            )
            ini_text = (game_dir / "uplay_ach_map.ini").read_text(encoding="utf-8")
            self.assertIn("SteamAppId = 2215260", ini_text)
            self.assertIn("1 = ScottPilgrim_Ach_1", ini_text)
            self.assertIn("3 = ScottPilgrim_Ach_3", ini_text)

            # Full rollback must restore original uplay_r2_loader64.dll and clean up created files
            rb_errors = rollback_r1_proxy(report)
            self.assertEqual(rb_errors, [])
            self.assertFalse((game_dir / "uplay_r2_orig64.dll").exists())
            self.assertFalse((game_dir / "uplay_ach_map.ini").exists())
            self.assertFalse(is_universal_proxy_dll(game_dir / "uplay_r2_loader64.dll"))
            self.assertEqual(
                hashlib.sha256((game_dir / "uplay_r2_loader64.dll").read_bytes()).hexdigest(),
                orig_sha,
            )

    def test_parse_proxy_log_r1_and_r2_and_missing_orig(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # R2 healthy log with unlock + ProductId
            r2_log = root / "r2.log"
            r2_log.write_text(
                "[2026-12-10 23:21:55][R2-x64] Universal R2 Proxy initialized. Self=uplay_r2_loader64.dll | "
                "Orig=uplay_r2_orig64.dll (LOADED) | SteamAppId=2215260 | WriteGSE=1 | WriteGoldberg=0 | MapEntries=19 | IdOffset=0\n"
                "[2026-12-10 23:21:55][R2-x64] UPC_Init called -> Version=33555712 | ProductId=5705\n"
                "[2026-12-10 23:28:27][R2-x64] UPC_AchievementUnlock -> RawID=3 | MappedID=3 -> Key=ScottPilgrim_Ach_3\n",
                encoding="utf-8",
            )
            rep = parse_proxy_log(r2_log)
            self.assertTrue(rep.exists)
            self.assertTrue(rep.healthy, rep.issues)
            self.assertEqual(rep.generation, "R2")
            self.assertEqual(rep.arch, "x64")
            self.assertEqual(rep.steam_appid, "2215260")
            self.assertEqual(rep.product_id, "5705")
            self.assertEqual(rep.unlocked_keys, ["ScottPilgrim_Ach_3 (RawID=3)"])

            # R1 log where orig DLL was quarantined/missing
            bad_log = root / "bad.log"
            bad_log.write_text(
                "[2026-12-11 07:14:07][x64] Universal Proxy initialized. Self=uplay_r1_loader64.dll | "
                "Orig=uplay_r1_orig64.dll (MISSING) | SteamAppId=298110 | WriteGSE=1 | WriteGoldberg=0 | MapEntries=57 | IdOffset=0\n",
                encoding="utf-8",
            )
            bad_rep = parse_proxy_log(bad_log)
            self.assertFalse(bad_rep.healthy)
            self.assertFalse(bad_rep.orig_loaded)
            self.assertTrue(any("MISSING" in i for i in bad_rep.issues))

    def test_persistent_app_logger_writes_log_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            try:
                log_path = setup_app_logger(Path(tmp) / "logs")
                log_info("Unit test persistent logger check")
                self.assertTrue(log_path.is_file())
                content = log_path.read_text(encoding="utf-8")
                self.assertIn("Unit test persistent logger check", content)
            finally:
                shutdown_app_logger()

    def test_frozen_onedir_resolves_app_dir_and_runtime_beside_exe(self) -> None:
        import sys
        from unittest import mock
        from core.runtime_paths import get_app_dir, get_bundle_dir, resolve_runtime_root

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            fake_exe = root / "Ubisoft_Ach_Hub.exe"
            fake_exe.write_bytes(b"MZ")
            internal = root / "_internal"
            internal.mkdir()
            (root / "runtime" / "proxy").mkdir(parents=True)
            (root / "runtime" / "proxy" / "uplay_r1_proxy64.dll").write_bytes(b"MZ")
            (root / "games_db.json").write_text('{"games": []}', encoding="utf-8")

            with mock.patch.object(sys, "frozen", True, create=True), \
                 mock.patch.object(sys, "executable", str(fake_exe)), \
                 mock.patch.object(sys, "_MEIPASS", str(internal), create=True):
                self.assertEqual(get_app_dir(), root)
                self.assertEqual(get_bundle_dir(), internal)
                self.assertEqual(resolve_runtime_root(), root)
                self.assertTrue((get_app_dir() / "games_db.json").is_file())
                self.assertTrue((resolve_runtime_root() / "runtime" / "proxy" / "uplay_r1_proxy64.dll").is_file())


if __name__ == "__main__":
    unittest.main()
