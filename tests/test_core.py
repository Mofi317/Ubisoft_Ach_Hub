"""Comprehensive unit tests for detector, mapper, schema generation, gse_writer, and read-only adapters."""

from __future__ import annotations

import json
import shutil
import struct
import sys
import tempfile
import unittest
import zlib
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
from core.config import ConfigManager, HubConfig, RegisteredGameProfile  # noqa: E402
from core.detector import (  # noqa: E402
    PE_MACHINE_X64,
    PE_MACHINE_X86,
    detect_pe_arch,
    detect_uplay_generation,
    inspect_dll_signature_status,
    scan_game_folder,
    validate_game_schema_json,
)
from core.gse_writer import GSESavesWriter  # noqa: E402
from core.mapper import (  # noqa: E402
    export_achievements_schema,
    generate_achievements_schema_json,
    load_ini_mapping,
    map_achievement_id,
    normalize_numeric_id,
)
from core.save_vault import SaveVault, detect_save_folders  # noqa: E402
from core.schema_fetcher import (  # noqa: E402
    fetch_from_steam,
    import_from_local_file,
    read_ubisoft_cache,
    save_profile_to_games_db,
)
from core.tray_service import TrayAutoWatchService  # noqa: E402

GAMES_DB_PATH = PROJECT_ROOT / "games_db.json"


def _write_minimal_pe(path: Path, machine: int) -> None:
    """Create a minimal synthetic PE header file for read-only PE arch unit tests."""
    dos_header = bytearray(0x80)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, 0x80)
    pe_sig_and_machine = b"PE\x00\x00" + struct.pack("<H", machine) + b"\x00" * 18
    path.write_bytes(bytes(dos_header) + pe_sig_and_machine)


class TestGamesDatabaseSchema(unittest.TestCase):
    def setUp(self) -> None:
        self.db = json.loads(GAMES_DB_PATH.read_text(encoding="utf-8"))
        self.by_slug = {g["slug"]: g for g in self.db["games"]}

    def test_required_games_and_ac4_all_60_achievements(self) -> None:
        expected_slugs = {
            "ac4_black_flag",
            "far_cry_3",
            "watch_dogs",
            "ac_rogue",
            "ac_origins",
            "pop_lost_crown",
        }
        self.assertTrue(expected_slugs.issubset(self.by_slug.keys()))

        ac4 = self.by_slug["ac4_black_flag"]
        self.assertEqual(ac4["generation"], "R1")
        self.assertEqual(ac4["arch"], "x86")
        self.assertEqual(ac4["exe"], "AC4BFSP.exe")
        self.assertEqual(ac4["uplay_ids"], ["273", "437", "441", "442"])
        self.assertEqual(ac4["steam_appid"], "242050")
        self.assertEqual(ac4["key_prefix"], "ACBF_Ach_")
        self.assertEqual(ac4["zero_pad"], 0)
        self.assertEqual(len(ac4["achievements"]), 60)

        for idx in range(1, 61):
            entry = ac4["achievements"][str(idx)]
            self.assertEqual(entry["api"], f"ACBF_Ach_{idx}")
            self.assertTrue(entry["name"])
            self.assertTrue(entry["desc"])


class TestDetector(unittest.TestCase):
    def setUp(self) -> None:
        self.db = json.loads(GAMES_DB_PATH.read_text(encoding="utf-8"))

    def test_pe_arch_x86_and_x64(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p86 = Path(tmp) / "game_x86.exe"
            p64 = Path(tmp) / "game_x64.exe"
            pbad = Path(tmp) / "not_pe.exe"
            _write_minimal_pe(p86, PE_MACHINE_X86)
            _write_minimal_pe(p64, PE_MACHINE_X64)
            pbad.write_bytes(b"NOT_A_PE_FILE")

            self.assertEqual(detect_pe_arch(p86), "x86")
            self.assertEqual(detect_pe_arch(p64), "x64")
            self.assertIsNone(detect_pe_arch(pbad))

    def test_scan_game_folder_r1_and_r2_matching(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ac4_dir = Path(tmp) / "AC4"
            ac4_dir.mkdir()
            _write_minimal_pe(ac4_dir / "AC4BFSP.exe", PE_MACHINE_X86)
            (ac4_dir / "uplay_r1_loader.dll").write_bytes(b"")

            res_r1 = scan_game_folder(ac4_dir, self.db)
            self.assertEqual(res_r1.uplay_gen, "R1")
            self.assertEqual(res_r1.arch, "x86")
            self.assertTrue(res_r1.dll_status["uplay_r1_loader.dll"])
            self.assertIsNotNone(res_r1.matched_game)
            assert res_r1.matched_game is not None
            self.assertEqual(res_r1.matched_game["slug"], "ac4_black_flag")

            pop_dir = Path(tmp) / "PoP"
            pop_dir.mkdir()
            _write_minimal_pe(pop_dir / "TheLostCrown.exe", PE_MACHINE_X64)
            (pop_dir / "upc_r2_loader64.dll").write_bytes(b"")

            res_r2 = scan_game_folder(pop_dir, self.db)
            self.assertEqual(res_r2.uplay_gen, "R2")
            self.assertEqual(res_r2.arch, "x64")
            self.assertTrue(res_r2.dll_status["upc_r2_loader64.dll"])
            self.assertIsNotNone(res_r2.matched_game)
            assert res_r2.matched_game is not None
            self.assertEqual(res_r2.matched_game["slug"], "pop_lost_crown")

            orbit_dir = Path(tmp) / "Orbit"
            orbit_dir.mkdir()
            (orbit_dir / "ubiorbitapi_r2_loader.dll").write_bytes(b"")
            gen, _status = detect_uplay_generation(orbit_dir)
            self.assertEqual(gen, "ORBIT")


class TestMapperAndSchemaGenerator(unittest.TestCase):
    def setUp(self) -> None:
        self.db = json.loads(GAMES_DB_PATH.read_text(encoding="utf-8"))
        self.by_slug = {g["slug"]: g for g in self.db["games"]}

    def test_normalization_and_mapping(self) -> None:
        ac4 = self.by_slug["ac4_black_flag"]
        origins = self.by_slug["ac_origins"]
        pop = self.by_slug["pop_lost_crown"]

        self.assertEqual(normalize_numeric_id(1), 1)
        self.assertEqual(normalize_numeric_id("1"), 1)
        self.assertEqual(normalize_numeric_id("ACH_45"), 45)
        self.assertEqual(normalize_numeric_id("001"), 1)
        self.assertIsNone(normalize_numeric_id("ACH_45_Report"))
        self.assertIsNone(normalize_numeric_id("Action_1"))

        self.assertEqual(map_achievement_id(1, ac4), "ACBF_Ach_1")
        self.assertEqual(map_achievement_id("ACH_45", ac4), "ACBF_Ach_45")
        self.assertIsNone(map_achievement_id("ACH_45_Report", ac4))

        # AC Origins zero_pad = 3
        self.assertEqual(map_achievement_id(1, origins), "001")
        self.assertEqual(map_achievement_id("ACH_12", origins), "012")
        self.assertEqual(map_achievement_id("001", origins), "001")

        # Prince of Persia prefix fallback
        self.assertEqual(map_achievement_id("11", pop), "POP_TLC_11")

    def test_ini_mapping_sections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ini = Path(tmp) / "uplay_ach_map.ini"
            ini.write_text(
                "[Map]\n1 = CUSTOM_ONE\n[AchievementMap]\nACH_2 = CUSTOM_TWO\n",
                encoding="utf-8",
            )
            parsed = load_ini_mapping(ini)
            self.assertEqual(parsed, {1: "CUSTOM_ONE", 2: "CUSTOM_TWO"})
            self.assertEqual(
                map_achievement_id("ACH_1", self.by_slug["ac4_black_flag"], custom_map=parsed),
                "CUSTOM_ONE",
            )

    def test_valid_achievements_schema_json_escaping(self) -> None:
        ac4 = self.by_slug["ac4_black_flag"]
        raw = generate_achievements_schema_json(ac4, use_prefixed_keys=False)
        parsed = json.loads(raw)  # Must parse cleanly with zero double-escaping bugs
        self.assertEqual(len(parsed), 60)
        self.assertEqual(parsed["59"]["displayName"], 'His Word Was "Perhaps"')
        self.assertEqual(parsed["1"]["earned"], 0)

        with tempfile.TemporaryDirectory() as tmp:
            out = export_achievements_schema(ac4, Path(tmp) / "achievements_schema.json", use_prefixed_keys=True)
            prefixed = json.loads(out.read_text(encoding="utf-8"))
            self.assertIn("ACBF_Ach_1", prefixed)
            self.assertIn("ACBF_Ach_59", prefixed)


class TestGSEWriter(unittest.TestCase):
    def test_atomic_write_preserve_earned_time_force_and_mirror(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gse_root = Path(tmp) / "GSE Saves"
            mirror_root = Path(tmp) / "Goldberg SteamEmu Saves"
            writer = GSESavesWriter(
                gse_saves_root=gse_root,
                mirror_goldberg_steam=True,
                goldberg_steam_root=mirror_root,
            )

            res1 = writer.record_unlock("242050", "ACBF_Ach_45", earned_time=1700000000)
            self.assertEqual(res1.status, "written")
            self.assertTrue((gse_root / "242050" / "achievements.json").is_file())
            self.assertTrue((mirror_root / "242050" / "achievements.json").is_file())

            # Without force, earned_time is preserved
            res_keep = writer.record_unlock("242050", "ACBF_Ach_45", earned_time=1799999999, force=False)
            self.assertEqual(res_keep.status, "already_earned")
            self.assertEqual(res_keep.earned_time, 1700000000)

            # With force=True (Test AW simulation), earned_time updates cleanly
            res_force = writer.record_unlock("242050", "ACBF_Ach_45", earned_time=1799999999, force=True)
            self.assertEqual(res_force.status, "written")
            self.assertEqual(res_force.earned_time, 1799999999)

            saved = json.loads((gse_root / "242050" / "achievements.json").read_text(encoding="utf-8"))
            mirrored = json.loads((mirror_root / "242050" / "achievements.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["ACBF_Ach_45"]["earned_time"], 1799999999)
            self.assertEqual(mirrored["ACBF_Ach_45"]["earned_time"], 1799999999)


class TestReadOnlyAdapters(unittest.TestCase):
    def setUp(self) -> None:
        self.db = json.loads(GAMES_DB_PATH.read_text(encoding="utf-8"))
        self.by_slug = {g["slug"]: g for g in self.db["games"]}

    def test_lumaplay_multi_id_registry_and_sync_existing(self) -> None:
        ac4 = self.by_slug["ac4_black_flag"]
        backend = InMemoryRegistryBackend()
        # Unlock ID 1 under Uplay ID 273 and ID 45 under Uplay ID 437
        backend.set_key(
            r"Software\LumaPlay\11111111-1111-1111-1111-111111111111\273\Achievements",
            {"ACH_1": 1, "ACH_1_Report": 1},
        )
        backend.set_key(
            r"Software\LumaPlay\11111111-1111-1111-1111-111111111111\437\Achievements",
            {"ACH_45": 1, "ACH_45_Report": 1},
        )
        backend.set_key(
            r"Software\LumaPlay\11111111-1111-1111-1111-111111111111\273\Actions",
            {"Action_1": 1},
        )

        with tempfile.TemporaryDirectory() as tmp:
            writer = GSESavesWriter(gse_saves_root=Path(tmp))
            adapter = LumaPlayAdapter(backend=backend)
            results = adapter.sync_existing(ac4, writer)
            self.assertEqual({r.api_key for r in results}, {"ACBF_Ach_1", "ACBF_Ach_45"})

            saved = json.loads((Path(tmp) / "242050" / "achievements.json").read_text(encoding="utf-8"))
            self.assertEqual(set(saved.keys()), {"ACBF_Ach_1", "ACBF_Ach_45"})

    def test_mini_uplay_r1_json_and_log_watcher(self) -> None:
        ac4 = self.by_slug["ac4_black_flag"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gse_root = root / "GSE Saves"
            r1_saves = root / "R1 UplayEmu Saves"
            (r1_saves / "273").mkdir(parents=True)
            (r1_saves / "273" / "achievements.json").write_text(
                json.dumps({"1": {"displayName": "Heroes Aren't Born", "earned": 1, "earned_time": 1750000001}}),
                encoding="utf-8",
            )
            log_file = root / "upc_r1.log"
            log_file.write_text(
                "[21:06:02.829][INFO] UPLAY_ACH_EarnAchievement => achievementId (16)\n",
                encoding="utf-8",
            )

            writer = GSESavesWriter(gse_saves_root=gse_root)
            adapter = MiniUplayR1Adapter(saves_root=r1_saves, log_path=log_file)
            results = adapter.poll_once(ac4, writer)
            self.assertEqual({r.api_key for r in results}, {"ACBF_Ach_1", "ACBF_Ach_16"})

    def test_goldberg_r2_fallback_json_and_log_watcher(self) -> None:
        pop = self.by_slug["pop_lost_crown"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            gse_root = root / "GSE Saves"
            r2_saves = root / "Goldberg UplayEmu Saves"
            (r2_saves / "6145").mkdir(parents=True)
            (r2_saves / "6145" / "achievements.json").write_text(
                json.dumps({"5": {"displayName": "Old Build", "earned": 1, "earned_time": 1750000005}}),
                encoding="utf-8",
            )
            log_file = root / "upc_r2.log"
            log_file.write_text(
                "[12:26:43.183][INFO]  UPC_AchievementUnlock => inId (11)\n",
                encoding="utf-8",
            )

            writer = GSESavesWriter(gse_saves_root=gse_root)
            adapter = GoldbergR2Adapter(saves_root=r2_saves, log_path=log_file)
            results = adapter.poll_once(pop, writer)
            self.assertEqual({r.api_key for r in results}, {"POP_TLC_5", "POP_TLC_11"})


class TestHubConfig(unittest.TestCase):
    def test_config_persistence_and_registered_games(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "hub_config.json"
            mgr = ConfigManager(cfg_path)

            # Missing file returns clean defaults (mirror_goldberg=True for dual AW compat)
            default_cfg = mgr.load()
            self.assertTrue(default_cfg.mirror_goldberg)
            self.assertFalse(default_cfg.tray_autowatch_enabled)
            self.assertEqual(default_cfg.registered_games, [])

            # Save settings + register & unregister games
            cfg = HubConfig(
                steam_api_key="TEST_KEY_123",
                ubisoft_cache_path=r"D:\UbiCache",
                mirror_goldberg=True,
                tray_autowatch_enabled=True,
            )
            mgr.save(cfg)
            mgr.register_game(
                RegisteredGameProfile(
                    game_key="ac4_black_flag",
                    game_name="Assassin's Creed IV: Black Flag",
                    exe_name="AC4BFSP.exe",
                    game_dir=r"D:\Games\AC4",
                    adapter_name="Mini_Uplay_API_Emu (R1)",
                )
            )

            loaded = mgr.load()
            self.assertEqual(loaded.steam_api_key, "TEST_KEY_123")
            self.assertEqual(loaded.effective_ubisoft_cache_path(), Path(r"D:\UbiCache"))
            self.assertTrue(loaded.mirror_goldberg)
            self.assertTrue(loaded.tray_autowatch_enabled)
            self.assertEqual(len(loaded.registered_games), 1)
            self.assertEqual(loaded.registered_games[0].exe_name, "AC4BFSP.exe")

            after_remove = mgr.unregister_game("ac4_black_flag")
            self.assertEqual(after_remove.registered_games, [])


class TestGameDoctorDetector(unittest.TestCase):
    def setUp(self) -> None:
        self.db = json.loads(GAMES_DB_PATH.read_text(encoding="utf-8"))

    def test_schema_validation_valid_invalid_and_double_escaped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gdir = Path(tmp)

            # Valid schema
            (gdir / "achievements_schema.json").write_text(
                json.dumps({"1": {"displayName": 'His Word Was "Perhaps"', "earned": 0}}),
                encoding="utf-8",
            )
            ok = validate_game_schema_json(gdir)
            self.assertTrue(ok.present)
            self.assertTrue(ok.valid)
            self.assertFalse(ok.double_escaped_warning)
            self.assertEqual(ok.achievement_count, 1)

            # Double-escaped quote anomaly
            (gdir / "achievements_schema.json").write_text(
                '{"1": {"displayName": "His Word Was \\\\\\"Perhaps\\\\\\"", "earned": 0}}\n',
                encoding="utf-8",
            )
            dbl = validate_game_schema_json(gdir)
            self.assertTrue(dbl.present)
            self.assertFalse(dbl.valid)
            self.assertTrue(dbl.double_escaped_warning)

            # Syntax error
            (gdir / "achievements_schema.json").write_text("{ broken json", encoding="utf-8")
            bad = validate_game_schema_json(gdir)
            self.assertTrue(bad.present)
            self.assertFalse(bad.valid)
            self.assertIn("JSON syntax error", bad.error or "")

    def test_dll_diagnostics_config_presence_and_doctor_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gdir = Path(tmp) / "AC4"
            gdir.mkdir()
            _write_minimal_pe(gdir / "AC4BFSP.exe", PE_MACHINE_X86)
            # Synthetic PE DLL containing Mini_Uplay marker bytes
            dll_path = gdir / "uplay_r1_loader.dll"
            _write_minimal_pe(dll_path, PE_MACHINE_X86)
            dll_path.write_bytes(dll_path.read_bytes() + b"\x00Mini_Uplay_API_Emu R1 UplayEmu Saves\x00")
            (gdir / "uplay_r1.ini").write_text("[Settings]\n", encoding="utf-8")
            (gdir / "achievements_schema.json").write_text(
                json.dumps({"1": {"displayName": "Test", "earned": 0}}),
                encoding="utf-8",
            )

            diag = inspect_dll_signature_status(dll_path)
            self.assertTrue(diag.present)
            self.assertEqual(diag.arch, "x86")
            self.assertIn("Mini_Uplay_API_Emu", diag.signature_status)

            scan = scan_game_folder(gdir, self.db)
            self.assertTrue(scan.config_files_present["uplay_r1.ini"])
            self.assertTrue(scan.config_files_present["achievements_schema.json"])
            self.assertIsNotNone(scan.schema_validation)
            assert scan.schema_validation is not None
            self.assertTrue(scan.schema_validation.valid)
            self.assertIn("Mini_Uplay_API_Emu", scan.doctor_summary)


class TestSchemaFetcher(unittest.TestCase):
    def test_local_ini_and_json_import(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ini_file = root / "sample.ini"
            ini_file.write_text(
                "[Achievements]\n"
                "Achievement_1 = First Blood - Win your first battle.\n"
                "Achievement_2 = Explorer - Discover all islands.\n",
                encoding="utf-8",
            )
            res_ini = import_from_local_file(ini_file, key_prefix="SAMPLE_")
            self.assertEqual(res_ini.source, "local_ini")
            self.assertEqual(res_ini.achievements["1"]["api"], "SAMPLE_1")
            self.assertEqual(res_ini.achievements["1"]["name"], "First Blood")
            self.assertEqual(res_ini.achievements["1"]["desc"], "Win your first battle.")

            json_file = root / "sample_schema.json"
            json_file.write_text(
                json.dumps(
                    [
                        {"name": "ACH_API_1", "displayName": "Alpha", "description": "First step"},
                        {"name": "ACH_API_2", "displayName": "Beta", "description": "Second step"},
                    ]
                ),
                encoding="utf-8",
            )
            res_json = import_from_local_file(json_file)
            self.assertEqual(res_json.source, "local_json")
            self.assertEqual(res_json.achievements["1"]["api"], "ACH_API_1")
            self.assertEqual(res_json.achievements["2"]["name"], "Beta")

    def test_ubisoft_cache_reader_plain_and_zlib(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "achievements"
            cache_dir.mkdir()
            payload = json.dumps(
                {
                    "1": {"displayName": "Cache Hero", "description": "Loaded from zlib cache."},
                    "2": {"displayName": "Second Trophy", "description": "All done."},
                }
            ).encode("utf-8")
            (cache_dir / "273_cache.bin").write_bytes(zlib.compress(payload))

            fetched = read_ubisoft_cache(cache_dir=cache_dir, uplay_id="273")
            self.assertEqual(fetched.source, "ubisoft_cache")
            self.assertEqual(fetched.uplay_id, "273")
            self.assertEqual(fetched.achievements["1"]["name"], "Cache Hero")

    def test_mocked_steam_api_and_keyless_fallback_and_save_to_games_db(self) -> None:
        # 1. Mocked Steam Web API GetSchemaForGame
        api_json = json.dumps(
            {
                "game": {
                    "gameName": "Mock Ubisoft Title",
                    "availableGameStats": {
                        "achievements": [
                            {"name": "MOCK_1", "displayName": "Opening Act", "description": "Finish prologue."}
                        ]
                    },
                }
            }
        )
        res_api = fetch_from_steam("123456", api_key="FAKE_KEY", http_get=lambda _u, _t: api_json)
        self.assertEqual(res_api.source, "steam_api")
        self.assertEqual(res_api.game_name, "Mock Ubisoft Title")
        self.assertEqual(res_api.achievements["1"]["api"], "MOCK_1")

        # 2. Mocked keyless public Steam Community HTML fallback
        comm_html = (
            "<html><head><title>Steam Community :: Keyless Game :: Achievements</title></head>"
            '<body><div class="achieveTxt"><h3>First Unlock</h3><h5>Do the thing.</h5></div></body></html>'
        )

        def _mock_keyless(url: str, _timeout: float) -> str:
            if "appdetails" in url:
                return json.dumps({"123456": {"success": True, "data": {"name": "Keyless Game"}}})
            return comm_html

        res_pub = fetch_from_steam("123456", api_key="", http_get=_mock_keyless)
        self.assertEqual(res_pub.source, "steam_public")
        self.assertEqual(res_pub.game_name, "Keyless Game")
        self.assertEqual(res_pub.achievements["1"]["name"], "First Unlock")

        # 3. Save profile directly into a temp copy of games_db.json
        with tempfile.TemporaryDirectory() as tmp:
            temp_db = Path(tmp) / "games_db.json"
            shutil.copy(GAMES_DB_PATH, temp_db)
            saved = save_profile_to_games_db(
                temp_db,
                {
                    "name": "Keyless Game",
                    "generation": "R2",
                    "arch": "x64",
                    "exe": "KeylessGame.exe",
                    "uplay_ids": "9001, 9002",
                    "steam_appid": "123456",
                    "key_prefix": "KG_",
                    "achievements": res_pub.achievements,
                },
            )
            reloaded = json.loads(temp_db.read_text(encoding="utf-8"))
            slugs = {g["slug"]: g for g in reloaded["games"]}
            self.assertIn(saved["slug"], slugs)
            self.assertEqual(slugs[saved["slug"]]["uplay_ids"], ["9001", "9002"])
            self.assertEqual(slugs[saved["slug"]]["achievement_count"], 1)


class TestSaveVault(unittest.TestCase):
    def test_detect_snapshot_skip_binaries_and_verified_restore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            appdata = root / "AppData"
            game_dir = root / "GameDir"
            in_folder_saves = game_dir / "Saves"
            in_folder_saves.mkdir(parents=True)
            (in_folder_saves / "slot1.sav").write_bytes(b"SAVE_VERSION_1")
            (in_folder_saves / "nested").mkdir()
            (in_folder_saves / "nested" / "profile.dat").write_bytes(b"PROFILE_V1")
            # Place a synthetic exe & dll to confirm vault skips binaries cleanly
            (in_folder_saves / "do_not_touch.dll").write_bytes(b"DLL_BYTES")

            r1_dir = appdata / "R1 UplayEmu Saves" / "273"
            r1_dir.mkdir(parents=True)

            game = {"slug": "ac4_black_flag", "name": "AC4", "uplay_ids": ["273"]}
            detected = detect_save_folders(game, game_dir=game_dir, appdata_root=appdata)
            found_paths = {d.path for d in detected if d.exists}
            self.assertIn(in_folder_saves, found_paths)
            self.assertIn(r1_dir, found_paths)

            vault = SaveVault(root / "save_vault")
            snap = vault.create_snapshot("ac4_black_flag", in_folder_saves, game_name="AC4", note="Before boss")
            self.assertEqual(snap.files_count, 2)  # .dll skipped!
            self.assertTrue((Path(snap.snapshot_dir) / "metadata.json").is_file())

            listed = vault.list_snapshots("ac4_black_flag")
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0].snapshot_id, snap.snapshot_id)

            # Modify save on disk, then restore snapshot
            (in_folder_saves / "slot1.sav").write_bytes(b"CORRUPTED_SAVE")
            res = vault.restore_snapshot(snap, verify_hashes=True)
            self.assertEqual(res.restored_files, 2)
            self.assertEqual((in_folder_saves / "slot1.sav").read_bytes(), b"SAVE_VERSION_1")
            self.assertEqual((in_folder_saves / "nested" / "profile.dat").read_bytes(), b"PROFILE_V1")
            # Untouched DLL remains completely intact
            self.assertEqual((in_folder_saves / "do_not_touch.dll").read_bytes(), b"DLL_BYTES")


class TestTrayAutoWatchService(unittest.TestCase):
    def test_enable_disable_pause_and_process_launch_exit(self) -> None:
        running = set()
        launched = []
        exited = []
        profile = RegisteredGameProfile(
            game_key="ac4_black_flag",
            game_name="Assassin's Creed IV: Black Flag",
            exe_name="AC4BFSP.exe",
            game_dir=r"D:\Games\AC4",
            adapter_name="Mini_Uplay_API_Emu (R1)",
        )

        svc = TrayAutoWatchService(
            get_registered_games=lambda: [profile],
            on_game_launched=lambda p: launched.append(p.game_key),
            on_game_exited=lambda p: exited.append(p.game_key),
            poll_interval=60.0,
            process_lister=lambda: set(running),
            enable_tray_icon=False,
        )

        # Disabled by default -> poll_once does nothing
        running.add("ac4bfsp.exe")
        svc.poll_once()
        self.assertEqual(launched, [])

        # Enable -> detects running registered game
        svc.set_enabled(True)
        self.assertTrue(svc.is_enabled)
        svc.poll_once()
        self.assertEqual(launched, ["ac4_black_flag"])
        self.assertIn("ac4_black_flag", svc.active_game_keys)

        # Pause -> ignores process exit while paused
        svc.toggle_pause()
        self.assertTrue(svc.is_paused)
        running.clear()
        svc.poll_once()
        self.assertEqual(exited, [])

        # Resume -> detects exit cleanly
        svc.toggle_pause()
        self.assertFalse(svc.is_paused)
        svc.poll_once()
        self.assertEqual(exited, ["ac4_black_flag"])
        self.assertEqual(svc.active_game_keys, set())

        # Disable cleanly stops service
        svc.set_enabled(False)
        self.assertFalse(svc.is_enabled)


if __name__ == "__main__":
    unittest.main()
