"""Unit tests for Universal Ubisoft Achievements Hub: expanded catalog, ProfileManager, progress viewer, and multi-adapter auto-sync."""

from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from adapters import (  # noqa: E402
    GoldbergR2Adapter,
    InMemoryRegistryBackend,
    LumaPlayAdapter,
    MiniUplayR1Adapter,
)
from core.detector import PE_MACHINE_X64, scan_game_folder  # noqa: E402
from core.gse_writer import GSESavesWriter  # noqa: E402
from core.profile_manager import ProfileManager, parse_schema_achievements  # noqa: E402
from core.progress_viewer import MultiAdapterSyncEngine, load_game_progress  # noqa: E402

GAMES_DB_PATH = PROJECT_ROOT / "games_db.json"


def _write_minimal_exe(path: Path, machine: int) -> None:
    dos_header = bytearray(0x80)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, 0x80)
    coff = b"PE\x00\x00" + struct.pack("<H", machine) + b"\x00" * 18
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(dos_header) + coff)


class TestExpandedCatalog(unittest.TestCase):
    def test_expanded_games_db_integrity(self) -> None:
        db = json.loads(GAMES_DB_PATH.read_text(encoding="utf-8"))
        games = db["games"]
        self.assertGreaterEqual(len(games), 20)

        slugs = set()
        for g in games:
            self.assertNotIn(g["slug"], slugs)
            slugs.add(g["slug"])
            self.assertIn(g["generation"], ("R1", "R2"))
            self.assertIn(g["arch"], ("x86", "x64"))
            self.assertTrue(g["name"])
            self.assertTrue(g["steam_appid"])
            self.assertIsInstance(g["uplay_ids"], list)
            self.assertGreaterEqual(len(g["uplay_ids"]), 1)

        # Spot-check both R1 and R2 additions
        self.assertIn("ac_unity", slugs)
        self.assertIn("ac_valhalla", slugs)
        self.assertIn("far_cry_6", slugs)
        self.assertIn("star_wars_outlaws", slugs)


class TestProfileManager(unittest.TestCase):
    def test_custom_profile_crud_search_fallback_and_schema_import(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pm = ProfileManager(GAMES_DB_PATH, root / "custom_games.json")

            initial_count = len(pm.list_games())
            self.assertGreaterEqual(initial_count, 20)

            # Add custom game profile
            saved = pm.add_or_update_profile(
                {
                    "name": "Synthetic Custom Ubisoft Game",
                    "generation": "R1",
                    "arch": "x86",
                    "exe": "SyntheticCustom.exe",
                    "uplay_ids": "410, 411",
                    "steam_appid": "242550",
                    "key_prefix": "SCUG_Ach_",
                    "zero_pad": 0,
                    "achievement_count": 50,
                }
            )
            self.assertEqual(saved["slug"], "synthetic_custom_ubisoft_game")
            self.assertEqual(saved["uplay_ids"], ["410", "411"])
            self.assertEqual(len(pm.list_games()), initial_count + 1)

            # Search finds custom game
            hits = pm.search_games("Synthetic Custom")
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["slug"], "synthetic_custom_ubisoft_game")

            # Import Steam list-format schema into custom profile
            schema_list = root / "custom_schema.json"
            schema_list.write_text(
                json.dumps(
                    [
                        {"name": "SCUG_Ach_1", "displayName": "Barbara's Free!", "description": "Free Barbara."},
                        {"name": "SCUG_Ach_2", "displayName": "Rock that Castle!", "description": "Finish Castle Rock."},
                    ]
                ),
                encoding="utf-8",
            )
            updated = pm.import_schema_into_profile("synthetic_custom_ubisoft_game", schema_list)
            self.assertEqual(len(updated["achievements"]), 2)
            self.assertEqual(updated["achievements"]["1"]["name"], "Barbara's Free!")

            # Import dict-format schema parsing check
            schema_dict = root / "dict_schema.json"
            schema_dict.write_text(
                json.dumps({"1": {"displayName": "First", "description": "Desc 1"}}),
                encoding="utf-8",
            )
            parsed_dict = parse_schema_achievements(schema_dict, key_prefix="PRE_")
            self.assertEqual(parsed_dict["1"]["api"], "PRE_1")

            # Fallback profile from unlisted folder scan
            unlisted_dir = root / "UnlistedUbisoftGame"
            _write_minimal_exe(unlisted_dir / "MyUbiGame.exe", PE_MACHINE_X64)
            (unlisted_dir / "upc_r2_loader64.dll").write_bytes(b"")
            scan = scan_game_folder(unlisted_dir, pm.as_games_db())
            self.assertIsNone(scan.matched_game)
            fb = pm.create_fallback_profile_from_scan(
                scan_result=scan,
                steam_appid="999999",
                uplay_ids=["8888"],
                key_prefix="MY_",
            )
            self.assertEqual(fb["generation"], "R2")
            self.assertEqual(fb["arch"], "x64")
            self.assertEqual(fb["exe"], "MyUbiGame.exe")

            # Export and import custom profiles into a fresh ProfileManager
            exp = root / "exported_custom.json"
            pm.export_custom_profiles(exp)
            pm2 = ProfileManager(GAMES_DB_PATH, root / "custom_games_2.json")
            imported_count = pm2.import_custom_profiles(exp)
            self.assertEqual(imported_count, 2)
            self.assertIsNotNone(pm2.get_game("synthetic_custom_ubisoft_game"))

            # Delete custom profile
            self.assertTrue(pm.delete_custom_profile("synthetic_custom_ubisoft_game"))
            self.assertIsNone(pm.get_game("synthetic_custom_ubisoft_game"))


class TestProgressViewerAndMultiSync(unittest.TestCase):
    def test_progress_viewer_and_multi_adapter_batch_sync(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gse_root = root / "GSE Saves"
            r1_saves = root / "R1 UplayEmu Saves"
            r2_saves = root / "Goldberg UplayEmu Saves"

            pm = ProfileManager(GAMES_DB_PATH, root / "custom.json")
            ac4 = pm.get_game("ac4_black_flag")
            pop = pm.get_game("pop_lost_crown")
            assert ac4 is not None and pop is not None

            # Populate R1 JSON (AC4 ID 1), LumaPlay Registry (AC4 ID 45), and R2 JSON (PoP ID 5)
            (r1_saves / "273").mkdir(parents=True)
            (r1_saves / "273" / "achievements.json").write_text(
                json.dumps({"1": {"earned": 1, "earned_time": 1750000010}}),
                encoding="utf-8",
            )
            reg_backend = InMemoryRegistryBackend()
            reg_backend.set_key(
                r"Software\LumaPlay\1111\437\Achievements",
                {"ACH_45": 1, "ACH_45_Report": 1},
            )
            (r2_saves / "6145").mkdir(parents=True)
            (r2_saves / "6145" / "achievements.json").write_text(
                json.dumps({"5": {"earned": 1, "earned_time": 1750000020}}),
                encoding="utf-8",
            )

            writer = GSESavesWriter(gse_saves_root=gse_root)
            engine = MultiAdapterSyncEngine()

            def _factory(game: dict) -> list:
                if game["generation"] == "R2":
                    return [GoldbergR2Adapter(saves_root=r2_saves)]
                return [
                    MiniUplayR1Adapter(saves_root=r1_saves),
                    LumaPlayAdapter(backend=reg_backend),
                ]

            summary = engine.sync_all_games(
                games=[ac4, pop],
                writer=writer,
                adapters_factory=_factory,
            )
            self.assertEqual(summary.games_processed, 2)
            self.assertEqual(summary.written, 3)

            # Verify progress report for AC4 (2 of 60 earned)
            ac4_report = load_game_progress(ac4, gse_root)
            self.assertEqual(ac4_report.total_count, 60)
            self.assertEqual(ac4_report.earned_count, 2)
            earned_keys = {i.api_key for i in ac4_report.items if i.earned}
            self.assertEqual(earned_keys, {"ACBF_Ach_1", "ACBF_Ach_45"})

            # Verify progress report for PoP (1 of 40 real Steam achievements earned)
            pop_report = load_game_progress(pop, gse_root)
            self.assertEqual(pop_report.total_count, 40)
            self.assertEqual(pop_report.earned_count, 1)
            self.assertTrue(any(i.api_key == "POP_TLC_5" and i.earned for i in pop_report.items))


if __name__ == "__main__":
    unittest.main()
