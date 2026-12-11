"""Wave 1 (P1-P4) unit tests using temporary directories and synthetic fixtures only.

Never touches real Ubisoft Connect files, real LumaPlay Registry keys, real Achievement Watcher
directories, or any game installation directories.
"""

from __future__ import annotations

import json
import os
import stat
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from adapters.lumaplay import (
    REG_BINARY,
    REG_DWORD,
    REG_MULTI_SZ,
    REG_QWORD,
    REG_SZ,
    LumaPlayAdapter,
    is_unlocked_registry_value,
)
from core.config import ConfigManager, HubConfig
from core.detector import discover_installed_ubisoft_games
from core.gse_writer import GSESavesWriter
from core.mapper import (
    ObjectiveResolver,
    build_objective_resolver,
    build_title_join_map,
    derive_prefixed_ids,
)
from core.schema_fetcher import read_ubisoft_cache
from core.ubisoft_cache import (
    UbisoftArchiveError,
    find_ubisoft_archive,
    find_ubisoft_configurations_paths,
    get_installed_ubisoft_products,
    merge_config_blocks,
    parse_ubisoft_configurations,
    parse_ubisoft_configurations_bytes,
    read_ubisoft_archive_in_memory,
    resolve_configurations_metadata_for_spec,
)
from core.watch_runtime import (
    COPIED_IN_UNLOCKS,
    DUPLICATE_UNLOCK_MS,
    RESET_CONFIRM_MS,
    BaselineCache,
    ChangeCoalescer,
    UnlockEventGuard,
    wait_for_file_stable,
)


class _TypedFakeLumaPlayBackend:
    """In-memory synthetic Registry backend returning typed (name, data, val_type) tuples."""

    def __init__(self, tree: Dict[str, Any]) -> None:
        self.tree = tree

    def enum_subkeys(self, path: str) -> List[str]:
        node = self.tree.get(path)
        if isinstance(node, dict):
            return list(node.get("_subkeys", []))
        return []

    def enum_values(self, path: str) -> List[Tuple[str, Any, int]]:
        node = self.tree.get(path)
        if isinstance(node, dict):
            return list(node.get("_values", []))
        return []


class _FakeUbisoftRegReader:
    """In-memory synthetic Registry reader for Ubisoft Connect launcher & Installs tests."""

    def __init__(
        self,
        values: Optional[Dict[Tuple[str, str, str], str]] = None,
        subkeys: Optional[Dict[Tuple[str, str], List[str]]] = None,
    ) -> None:
        self._values = values or {}
        self._subkeys = subkeys or {}

    def get_value(self, hive: str, subkey: str, value_name: str) -> Optional[str]:
        return self._values.get((hive.upper(), subkey, value_name))

    def enum_subkeys(self, hive: str, subkey: str) -> List[str]:
        return list(self._subkeys.get((hive.upper(), subkey), []))


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance_ms(self, ms: float) -> None:
        self.now += ms / 1000.0


# --- P1: LumaPlay Registry Validation & Dual AW Compatibility ---


class TestP1LumaPlayRegistryValidation(unittest.TestCase):
    def test_reg_dword_and_qword_validation(self) -> None:
        self.assertTrue(is_unlocked_registry_value(1, REG_DWORD))
        self.assertTrue(is_unlocked_registry_value(1, REG_QWORD))
        self.assertTrue(is_unlocked_registry_value(1))

        for bad in (0, 2, -1, 0xFFFFFFFF, True, False, None):
            self.assertFalse(is_unlocked_registry_value(bad, REG_DWORD), f"Expected False for {bad!r}")
            self.assertFalse(is_unlocked_registry_value(bad, REG_QWORD), f"Expected False for {bad!r}")

        # Type mismatch: int passed with REG_SZ or REG_BINARY must fail
        self.assertFalse(is_unlocked_registry_value(1, REG_SZ))
        self.assertFalse(is_unlocked_registry_value(1, REG_BINARY))

    def test_reg_sz_validation(self) -> None:
        self.assertTrue(is_unlocked_registry_value("1", REG_SZ))
        self.assertTrue(is_unlocked_registry_value(" 1 ", REG_SZ))
        self.assertTrue(is_unlocked_registry_value("1\x00", REG_SZ))

        for bad in ("", "0", "2", "-1", "true", "yes", "1.0", "1,1", "1 1", "1\x001", "abc"):
            self.assertFalse(is_unlocked_registry_value(bad, REG_SZ), f"Expected False for {bad!r}")

        # Type mismatch
        self.assertFalse(is_unlocked_registry_value("1", REG_DWORD))
        self.assertFalse(is_unlocked_registry_value("1", REG_BINARY))

    def test_reg_binary_validation(self) -> None:
        for good in (
            b"\x01",
            b"\x01\x00",
            b"\x01\x00\x00\x00",
            b"\x01\x00\x00\x00\x00\x00\x00\x00",
            bytearray(b"\x01\x00\x00\x00"),
        ):
            self.assertTrue(is_unlocked_registry_value(good, REG_BINARY), f"Expected True for {good!r}")

        for bad in (
            b"",
            b"\x00",
            b"\x00\x00\x00\x00",
            b"\x02",
            b"\x02\x00\x00\x00",
            b"\x01\x01",
            b"\x01\x00\x00",  # 3-byte invalid integer width
            b"1",  # ASCII 0x31 == 49, NOT numeric 1
            b"\x00\x00\x00\x01",  # big-endian 1 != little-endian 1
            b"\x01" + b"\x00" * 15,  # 16-byte arbitrary blob
        ):
            self.assertFalse(is_unlocked_registry_value(bad, REG_BINARY), f"Expected False for {bad!r}")

        # Type mismatch
        self.assertFalse(is_unlocked_registry_value(b"\x01", REG_DWORD))

    def test_unsupported_types_and_multi_sz_rejected(self) -> None:
        self.assertFalse(is_unlocked_registry_value(["1"], REG_MULTI_SZ))
        self.assertFalse(is_unlocked_registry_value(["1", "0"], REG_MULTI_SZ))
        self.assertFalse(is_unlocked_registry_value(1, 0))  # REG_NONE
        self.assertFalse(is_unlocked_registry_value("1", 6))  # REG_LINK

    def test_adapter_filters_invalid_values_and_detects_zero_to_one_transition(self) -> None:
        game = {
            "slug": "test_r1_game",
            "name": "Test R1 Game",
            "uplay_ids": ["273"],
            "steam_appid": "242050",
            "key_prefix": "AC4_",
            "zero_pad": 0,
        }
        tree: Dict[str, Any] = {
            r"Software\LumaPlay": {"_subkeys": ["acct1"]},
            r"Software\LumaPlay\acct1\273\Achievements": {
                "_values": [
                    ("ACH_1", 0, REG_DWORD),
                    ("ACH_2", "0", REG_SZ),
                    ("ACH_3", b"\x00\x00\x00\x00", REG_BINARY),
                    ("ACH_4", b"\x01\x01", REG_BINARY),
                    ("ACH_5", 1, REG_DWORD),
                    ("ACH_6", "1", REG_SZ),
                    ("ACH_7", b"\x01\x00\x00\x00", REG_BINARY),
                    ("ACH_8", b"\x01", REG_BINARY),
                    ("ACH_9", ["1"], REG_MULTI_SZ),
                    ("ACH_10", True, REG_DWORD),
                    ("ACH_5_Report", 1, REG_DWORD),
                    ("Action_1", 1, REG_DWORD),
                ]
            },
        }
        backend = _TypedFakeLumaPlayBackend(tree)
        with tempfile.TemporaryDirectory() as tmp:
            writer = GSESavesWriter(gse_saves_root=Path(tmp) / "GSE Saves")
            adapter = LumaPlayAdapter(backend=backend)

            first = adapter.poll_once(game, writer)
            self.assertEqual(
                {r.api_key for r in first},
                {"AC4_5", "AC4_6", "AC4_7", "AC4_8"},
            )

            # Live 0 -> 1 transition on ACH_1 must be detected on the next poll
            tree[r"Software\LumaPlay\acct1\273\Achievements"]["_values"][0] = ("ACH_1", 1, REG_DWORD)
            second = adapter.poll_once(game, writer)
            self.assertEqual([r.api_key for r in second], ["AC4_1"])


class TestP1DualAWCompatibility(unittest.TestCase):
    def test_config_default_and_migration_preserves_explicit_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "hub_config.json"
            mgr = ConfigManager(cfg_path)

            # 1. Missing config defaults mirror_goldberg=True
            self.assertTrue(mgr.load().mirror_goldberg)

            # 2. Legacy config missing `mirror_goldberg` key defaults to True
            cfg_path.write_text(
                json.dumps({"schema_version": 1, "steam_api_key": "ABC"}),
                encoding="utf-8",
            )
            migrated = mgr.load()
            self.assertTrue(migrated.mirror_goldberg)
            self.assertEqual(migrated.steam_api_key, "ABC")

            # 3. Existing user choice `"mirror_goldberg": false` is strictly preserved
            cfg_path.write_text(
                json.dumps({"schema_version": 1, "mirror_goldberg": False, "steam_api_key": "XYZ"}),
                encoding="utf-8",
            )
            preserved = mgr.load()
            self.assertFalse(preserved.mirror_goldberg)
            self.assertEqual(preserved.steam_api_key, "XYZ")

            # 4. Saving HubConfig(mirror_goldberg=False) persists False
            mgr.save(HubConfig(mirror_goldberg=False))
            self.assertFalse(mgr.load().mirror_goldberg)

    def test_mirrored_writes_identical_earned_time_and_strict_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gse_root = Path(tmp) / "GSE Saves"
            mirror_root = Path(tmp) / "Goldberg SteamEmu Saves"
            writer = GSESavesWriter(
                gse_saves_root=gse_root,
                mirror_goldberg_steam=True,
                goldberg_steam_root=mirror_root,
            )

            r1 = writer.record_unlock(
                "242050",
                "ACH_1",
                earned_time=1700001234,
            )
            self.assertEqual(r1.status, "written")
            self.assertEqual(r1.earned_time, 1700001234)
            self.assertIsNotNone(r1.mirrored_path)

            primary_path = gse_root / "242050" / "achievements.json"
            mirror_path = mirror_root / "242050" / "achievements.json"
            primary_data = json.loads(primary_path.read_text(encoding="utf-8"))
            mirror_data = json.loads(mirror_path.read_text(encoding="utf-8"))
            self.assertEqual(primary_data["ACH_1"]["earned_time"], 1700001234)
            self.assertEqual(mirror_data["ACH_1"]["earned_time"], 1700001234)

            p_mtime_before = primary_path.stat().st_mtime_ns
            m_mtime_before = mirror_path.stat().st_mtime_ns

            # Subsequent poll with a different timestamp must be a complete no-op on both files
            r2 = writer.record_unlock(
                "242050",
                "ACH_1",
                earned_time=1700009999,
            )
            self.assertEqual(r2.status, "already_earned")
            self.assertEqual(r2.earned_time, 1700001234)
            self.assertEqual(primary_path.stat().st_mtime_ns, p_mtime_before)
            self.assertEqual(mirror_path.stat().st_mtime_ns, m_mtime_before)

            # If primary was wiped while mirror still has earned_time, primary converges onto mirror's timestamp
            primary_path.unlink()
            r3 = writer.record_unlock(
                "242050",
                "ACH_1",
                earned_time=1700099999,
            )
            self.assertEqual(r3.status, "written")
            self.assertEqual(r3.earned_time, 1700001234)
            self.assertEqual(
                json.loads(primary_path.read_text(encoding="utf-8"))["ACH_1"]["earned_time"],
                1700001234,
            )
            self.assertEqual(mirror_path.stat().st_mtime_ns, m_mtime_before)

    def test_mirror_disabled_and_appid_path_traversal_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gse_root = Path(tmp) / "GSE Saves"
            mirror_root = Path(tmp) / "Goldberg SteamEmu Saves"
            writer = GSESavesWriter(
                gse_saves_root=gse_root,
                mirror_goldberg_steam=False,
                goldberg_steam_root=mirror_root,
            )

            res = writer.record_unlock("242050", "ACH_1", earned_time=1700000001)
            self.assertIsNone(res.mirrored_path)
            self.assertTrue((gse_root / "242050" / "achievements.json").is_file())
            self.assertFalse(mirror_root.exists())

            for bad_appid in ("", "..", "../evil", "a/b", r"a\b", "C:123", "123\x00"):
                with self.assertRaises(ValueError, msg=f"Expected ValueError for {bad_appid!r}"):
                    writer.record_unlock(bad_appid, "ACH_1")


# --- P2: Ubisoft Connect Local Cache & Configurations Parser ---


class TestP2UbisoftCache(unittest.TestCase):
    def test_in_memory_extensionless_zip_and_leading_zero_collision_preservation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive_path = root / "720_a1b2c3d4"  # Extensionless ZIP as written by Ubisoft Connect
            with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr(
                    "en-US_loc.txt",
                    "\ufeff001\tZero Padded First\tDesc padded\r\n"
                    "1\tPlain One\tDesc plain\r\n"
                    "2\tSecond Trophy\tUnlock the second\r\n",
                )
                zf.writestr("fr-FR_loc.txt", "2\tDeuxième Trophée\tDébloquer le second\n")
                zf.writestr("001.png", b"\x89PNG\r\n\x1a\nPAD")
                zf.writestr("1.png", b"\x89PNG\r\n\x1a\nRAW")

            before_files = sorted(p.name for p in root.iterdir())
            data = read_ubisoft_archive_in_memory(archive_path)
            after_files = sorted(p.name for p in root.iterdir())

            # Strictly in-memory: no files extracted onto disk
            self.assertEqual(before_files, after_files)
            # Leading-zero IDs are NOT silently merged
            self.assertEqual(set(data.ids), {"001", "1", "2"})
            self.assertTrue(len(data.collisions) >= 1)
            self.assertEqual(data.pick_text("001", "display_name", "english"), "Zero Padded First")
            self.assertEqual(data.pick_text("1", "display_name", "english"), "Plain One")
            self.assertEqual(data.pick_text("2", "display_name", "french"), "Deuxième Trophée")
            # Fallback from missing French key to English
            self.assertEqual(data.pick_text("1", "display_name", "french"), "Plain One")
            self.assertEqual(data.icon_bytes["001"], b"\x89PNG\r\n\x1a\nPAD")
            self.assertEqual(data.icon_bytes["1"], b"\x89PNG\r\n\x1a\nRAW")

    def test_zip_security_rejects_zip_slip_symlinks_oversized_and_corrupt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hostile_zip = root / "999_hostile"
            with zipfile.ZipFile(hostile_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("../escape.txt", "pwned")
                zf.writestr("/abs_escape.txt", "pwned")
                zf.writestr(r"C:\win_escape.txt", "pwned")
                zf.writestr("sub/../../traversal.txt", "pwned")

                symlink_info = zipfile.ZipInfo("en-US_loc.txt")
                symlink_info.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(symlink_info, "/etc/passwd")

                zf.writestr("fr-FR_loc.txt", "1\tValid Safe\tSafe desc\n")
                zf.writestr("de-DE_loc.txt", "1\t" + ("A" * 5000) + "\tdesc\n")

            data = read_ubisoft_archive_in_memory(hostile_zip, max_entry_bytes=1024)
            self.assertEqual(data.ids, ("1",))
            self.assertEqual(data.pick_text("1", "display_name", "french"), "Valid Safe")
            # Symlink en-US_loc.txt, Zip-Slip paths, and oversized de-DE_loc.txt all rejected
            self.assertNotIn("english", data.localizations)
            self.assertNotIn("german", data.localizations)
            self.assertGreaterEqual(len(data.rejected_entries), 6)
            self.assertFalse((root.parent / "escape.txt").exists())

            # Corrupt ZIP must raise UbisoftArchiveError (and ValueError via schema_fetcher)
            corrupt = root / "888_corrupt.zip"
            corrupt.write_bytes(b"PK\x03\x04not_a_real_zip_payload_at_all")
            with self.assertRaises(UbisoftArchiveError):
                read_ubisoft_archive_in_memory(corrupt)
            with self.assertRaises(ValueError):
                read_ubisoft_cache(cache_file=corrupt)

    def test_configurations_utf8_blocklist_placeholder_and_storefront_merge(self) -> None:
        raw_cfg = (
            b"\x00\xff\xfe"
            + (
                "version: 2.0\n"
                "root:\n"
                "  name: Steam\n"
                "  achievements: 720_a1b2c3d4\n"
                "  third_party_platform:\n"
                "    name: Steam\n"
                "\n"
                "version: 2.0\n"
                "root:\n"
                "  name: RELATED_GAMENAME_116\n"
                "  game_identifier: \"Assassin's Creed® Mirage — Édition\"\n"
                "  achievements: cache/achievements/720_a1b2c3d4.zip\n"
                "  background_image: bg.jpg\n"
                "\n"
                "version: 2.0\n"
                "root:\n"
                "  name: UNO\n"
                "  achievements: 123_unohash\n"
            ).encode("utf-8")
        )
        blocks = parse_ubisoft_configurations_bytes(raw_cfg)
        self.assertEqual(len(blocks), 3)

        merged = resolve_configurations_metadata_for_spec("720_a1b2c3d4", blocks)
        self.assertIsNotNone(merged)
        assert merged is not None
        self.assertEqual(merged.title, "Assassin's Creed® Mirage — Édition")
        self.assertIn("steam", merged.storefronts)
        self.assertEqual(merged.background_image, "bg.jpg")

        uno = resolve_configurations_metadata_for_spec("123_unohash", blocks)
        self.assertIsNotNone(uno)
        assert uno is not None
        self.assertEqual(uno.title, "UNO")

        # Empty merge returns None safely
        self.assertIsNone(merge_config_blocks([]))

    def test_localappdata_configurations_priority_stale_installs_and_schema_fetcher(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            local_app = root / "LocalAppData"
            launcher_dir = root / "UbisoftLauncher"
            valid_game_dir = root / "Games" / "Mirage"
            valid_game_dir.mkdir(parents=True)
            stale_game_dir = root / "Games" / "UninstalledGame"

            # Configurations path priority: %LOCALAPPDATA% before <LauncherDir>
            cfg_paths = find_ubisoft_configurations_paths(
                launcher_dirs=[launcher_dir],
                env={"LOCALAPPDATA": str(local_app)},
            )
            self.assertEqual(
                cfg_paths[0],
                local_app / "Ubisoft Game Launcher" / "cache" / "configuration" / "configurations",
            )
            self.assertEqual(
                cfg_paths[1],
                launcher_dir / "cache" / "configuration" / "configurations",
            )

            # Registry Installs discovery filters stale uninstalled directories
            reg = _FakeUbisoftRegReader(
                subkeys={
                    ("HKLM", r"Software\WOW6432Node\Ubisoft\Launcher\Installs"): ["6100", "9999"],
                },
                values={
                    ("HKLM", r"Software\WOW6432Node\Ubisoft\Launcher\Installs\6100", "InstallDir"): str(valid_game_dir),
                    ("HKLM", r"Software\WOW6432Node\Ubisoft\Launcher\Installs\9999", "InstallDir"): str(stale_game_dir),
                },
            )
            installed = get_installed_ubisoft_products(registry_reader=reg, verify_exists=True)
            self.assertEqual([p.uplay_id for p in installed], ["6100"])
            discovered = discover_installed_ubisoft_games(registry_reader=reg, verify_exists=True)
            self.assertEqual(len(discovered), 1)
            self.assertEqual(discovered[0]["uplay_id"], "6100")

            # End-to-end find_ubisoft_archive + schema_fetcher.read_ubisoft_cache
            ach_dir = launcher_dir / "cache" / "achievements"
            cfg_dir = launcher_dir / "cache" / "configuration"
            ach_dir.mkdir(parents=True)
            cfg_dir.mkdir(parents=True)

            cfg_file = cfg_dir / "configurations"
            cfg_file.write_text(
                "version: 2.0\nroot:\n  display_name: Mirage Test\n  achievements: 6100_spec1\n",
                encoding="utf-8",
            )
            zip_file = ach_dir / "6100_spec1"
            with zipfile.ZipFile(zip_file, "w") as zf:
                zf.writestr("en-US_loc.txt", "1\tBaghdad Dawn\tArrive in Baghdad\n2\tHidden One\tComplete initiation\n")

            found_path, found_meta = find_ubisoft_archive(
                "6100",
                cache_dirs=[ach_dir],
                configurations_path=cfg_file,
            )
            self.assertEqual(found_path, zip_file)
            self.assertIsNotNone(found_meta)
            assert found_meta is not None
            self.assertEqual(found_meta.title, "Mirage Test")

            fetched = read_ubisoft_cache(cache_dir=ach_dir, uplay_id="6100")
            self.assertEqual(fetched.game_name, "Mirage Test")
            self.assertEqual(fetched.uplay_id, "6100")
            self.assertEqual(fetched.achievements["1"]["name"], "Baghdad Dawn")
            self.assertEqual(fetched.achievements["2"]["desc"], "Complete initiation")


# --- P3: Collision-Safe Objective Resolver ---


class TestP3ObjectiveResolver(unittest.TestCase):
    def test_derive_prefixed_ids_valid_and_collision_rejection(self) -> None:
        conv = derive_prefixed_ids([{"name": "ACH_001"}, {"name": "ACH_002"}, {"name": "ACH_010"}])
        self.assertIsNotNone(conv)
        assert conv is not None
        self.assertEqual(conv.prefix, "ACH_")
        self.assertEqual(conv.count, 3)
        self.assertEqual(conv.ids, (1, 2, 10))
        self.assertTrue(conv.has_leading_zeros)

        # Leading-zero collision MUST return None (never silently merge ACH_01 and ACH_1!)
        self.assertIsNone(derive_prefixed_ids(["ACH_01", "ACH_1"]))
        # Mixed prefix MUST return None
        self.assertIsNone(derive_prefixed_ids(["ACH_1", "TROPHY_2"]))
        # Non-numeric suffix or empty MUST return None
        self.assertIsNone(derive_prefixed_ids(["ACH_FIRST", "ACH_SECOND"]))
        self.assertIsNone(derive_prefixed_ids([]))

    def test_resolver_preserves_leading_zeros_and_poisons_collisions(self) -> None:
        # 1. Collision-free padded schema allows canonical lookup ("1" -> "ACH_001")
        clean_resolver = build_objective_resolver(["ACH_001", "ACH_002"])
        self.assertEqual(clean_resolver.resolve("1"), "ACH_001")
        self.assertEqual(clean_resolver.resolve("001"), "ACH_001")
        self.assertEqual(clean_resolver.resolve("ACH_1"), "ACH_001")
        self.assertEqual(clean_resolver.resolve("ACH_002"), "ACH_002")
        self.assertIsNone(clean_resolver.resolve("ACH_1_Report"))
        self.assertIsNone(clean_resolver.resolve("Action_1"))
        self.assertIsNone(clean_resolver.resolve(True))

        # 2. Leading-zero colliding schema MUST NOT merge "ACH_01" and "ACH_1"
        colliding_resolver = build_objective_resolver(["ACH_01", "ACH_1"])
        self.assertEqual(colliding_resolver.resolve("ACH_01"), "ACH_01")
        self.assertEqual(colliding_resolver.resolve("ACH_1"), "ACH_1")
        self.assertEqual(colliding_resolver.resolve("01"), "ACH_01")
        self.assertEqual(colliding_resolver.resolve("1"), "ACH_1")
        # Ambiguous unrepresented padding must NOT guess
        self.assertIsNone(colliding_resolver.resolve("001"))

        # 3. Bare leading-zero identifiers stay distinct
        bare_resolver = build_objective_resolver(["001", "1"])
        self.assertEqual(bare_resolver.resolve("001"), "001")
        self.assertEqual(bare_resolver.resolve("1"), "1")
        self.assertIsNone(bare_resolver.resolve("01"))

        # 4. Two distinct prefixes sharing exact trailing digits poison trailing-digit lookup
        ambig_digits = ObjectiveResolver(["FOO_01", "BAR_01"], canonical=False)
        self.assertTrue(ambig_digits.has_collisions)
        self.assertIsNone(ambig_digits.resolve("01"))
        self.assertEqual(ambig_digits.resolve("FOO_01"), "FOO_01")
        self.assertEqual(ambig_digits.resolve("BAR_01"), "BAR_01")

        # 5. Explicit objective map collision disables canonical bucket while keeping exact raw keys
        explicit_collision = ObjectiveResolver(
            ["ACH_ALPHA", "ACH_BETA"],
            explicit_objective_ids={"001": "ACH_ALPHA", "1": "ACH_BETA"},
        )
        self.assertTrue(explicit_collision.has_collisions)
        self.assertEqual(explicit_collision.resolve("001"), "ACH_ALPHA")
        self.assertEqual(explicit_collision.resolve("1"), "ACH_BETA")
        self.assertIsNone(explicit_collision.resolve("01"))

    def test_title_join_fallback_unique_vs_ambiguous(self) -> None:
        ubi_titles = {
            "007": "First Blood",
            "8": "Duplicate Title",
            "9": "Duplicate Title",
            "10": "Unique Steam Dup",
        }
        steam_titles = {
            "STEAM_FB": "First Blood!",
            "STEAM_DUP_A": "Duplicate Title",
            "STEAM_U1": "Unique Steam Dup",
            "STEAM_U2": "Unique Steam Dup",
        }
        joined, warnings = build_title_join_map(ubi_titles, steam_titles)
        self.assertEqual(joined, {"007": "STEAM_FB"})
        self.assertEqual(len(warnings), 2)

        resolver = build_objective_resolver(
            list(steam_titles.keys()),
            ubisoft_loc_titles=ubi_titles,
            steam_display_names=steam_titles,
        )
        self.assertEqual(resolver.resolve("007"), "STEAM_FB")
        self.assertEqual(resolver.resolve("7"), "STEAM_FB")
        self.assertIsNone(resolver.resolve("8"))
        self.assertIsNone(resolver.resolve("9"))
        self.assertIsNone(resolver.resolve("10"))


# --- P4: Watch Runtime Primitives ---


class TestP4WatchRuntime(unittest.TestCase):
    def test_wait_for_file_stable_settled_and_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            present = root / "save.json"
            present.write_text('{"ACH_1": {"earned": true}}', encoding="utf-8")

            self.assertTrue(wait_for_file_stable(present, interval_ms=10, max_wait_ms=300))

            missing = root / "does_not_exist.json"
            self.assertFalse(wait_for_file_stable(missing, interval_ms=10, max_wait_ms=40))

    def test_baseline_cache_atomic_roundtrip_and_corrupt_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache_path = Path(tmp) / "baselines.json"
            cache = BaselineCache(cache_path)
            self.assertIsNone(cache.get_baseline("scope_a"))

            cache.set_baseline("scope_a", ["001", "1", "ACH_2"])
            reloaded = BaselineCache(cache_path)
            self.assertEqual(reloaded.get_baseline("scope_a"), {"001", "1", "ACH_2"})

            reloaded.clear_baseline("scope_a")
            self.assertIsNone(BaselineCache(cache_path).get_baseline("scope_a"))

            # Corrupt JSON degrades safely to None and heals on next write
            cache_path.write_text("{corrupt json", encoding="utf-8")
            corrupted = BaselineCache(cache_path)
            self.assertIsNone(corrupted.get_baseline("scope_a"))
            corrupted.set_baseline("scope_b", ["ACH_9"])
            self.assertEqual(BaselineCache(cache_path).get_baseline("scope_b"), {"ACH_9"})

    def test_unlock_event_guard_flood_incremental_duplicate_and_reset_debounce(self) -> None:
        clock = _FakeClock(5000.0)
        with tempfile.TemporaryDirectory() as tmp:
            cache = BaselineCache(Path(tmp) / "guard_baselines.json")
            guard = UnlockEventGuard(
                baseline_cache=cache,
                copied_in_threshold=COPIED_IN_UNLOCKS,
                reset_confirm_ms=RESET_CONFIRM_MS,
                duplicate_window_ms=DUPLICATE_UNLOCK_MS,
                clock=clock,
            )

            # 1. Copied-in save with >10 unlocks is silently baselined (0 emitted)
            copied_ids = [f"ACH_{i}" for i in range(1, COPIED_IN_UNLOCKS + 2)]
            ev_copied = guard.evaluate("copied_save", copied_ids)
            self.assertTrue(ev_copied.seeded_silently)
            self.assertEqual(ev_copied.newly_unlocked, ())
            self.assertEqual(ev_copied.baseline_size, len(copied_ids))

            # Incremental unlock on that baselined save emits ONLY the new achievement
            ev_inc = guard.evaluate("copied_save", copied_ids + ["ACH_NEW"])
            self.assertFalse(ev_inc.seeded_silently)
            self.assertEqual(ev_inc.newly_unlocked, ("ACH_NEW",))

            # 2. Fresh save with <=10 unlocks emits them
            ev_fresh = guard.evaluate("fresh_save", ["001", "2"])
            self.assertFalse(ev_fresh.seeded_silently)
            self.assertEqual(ev_fresh.newly_unlocked, ("001", "2"))

            # 3. Transient vanish (< 1000ms) does NOT reset baseline
            self.assertFalse(guard.report_missing("fresh_save"))
            clock.advance_ms(500)
            self.assertFalse(guard.report_missing("fresh_save"))
            # File reappears -> baseline intact, zero re-toasts
            ev_back = guard.evaluate("fresh_save", ["001", "2"])
            self.assertEqual(ev_back.newly_unlocked, ())

            # 4. Persistent vanish (>= 1000ms) confirms reset and clears baseline
            self.assertFalse(guard.report_missing("fresh_save"))
            clock.advance_ms(RESET_CONFIRM_MS)
            self.assertTrue(guard.report_missing("fresh_save"))
            self.assertIsNone(cache.get_baseline("fresh_save"))

            # 5. Re-unlocking same ID within DUPLICATE_UNLOCK_MS (15000ms) is suppressed
            ev_dup = guard.evaluate("fresh_save", ["001"])
            self.assertEqual(ev_dup.newly_unlocked, ())
            self.assertEqual(ev_dup.suppressed_duplicates, ("001",))

            # Reset again and advance past DUPLICATE_UNLOCK_MS -> allowed again
            self.assertFalse(guard.report_missing("fresh_save"))
            clock.advance_ms(RESET_CONFIRM_MS)
            self.assertTrue(guard.report_missing("fresh_save"))
            clock.advance_ms(DUPLICATE_UNLOCK_MS)
            ev_allowed = guard.evaluate("fresh_save", ["001"])
            self.assertEqual(ev_allowed.newly_unlocked, ("001",))

    def test_change_coalescer_serializes_same_key_and_coalesces_burst(self) -> None:
        errors: List[Tuple[str, Exception]] = []
        coalescer = ChangeCoalescer(error_handler=lambda k, exc: errors.append((k, exc)))

        gate = threading.Event()
        started_first = threading.Event()
        active_lock = threading.Lock()
        active_count = 0
        max_concurrent = 0
        runs: List[int] = []

        def make_job(tag: int) -> Any:
            def _job() -> None:
                nonlocal active_count, max_concurrent
                with active_lock:
                    active_count += 1
                    max_concurrent = max(max_concurrent, active_count)
                try:
                    if tag == 1:
                        started_first.set()
                        gate.wait(timeout=2.0)
                    runs.append(tag)
                finally:
                    with active_lock:
                        active_count -= 1

            return _job

        self.assertTrue(coalescer.submit("save_1", make_job(1)))
        self.assertTrue(started_first.wait(timeout=2.0))

        # Burst of overlapping events while job 1 is running -> coalesced to final callback (4)
        self.assertFalse(coalescer.submit("save_1", make_job(2)))
        self.assertFalse(coalescer.submit("save_1", make_job(3)))
        self.assertFalse(coalescer.submit("save_1", make_job(4)))

        gate.set()
        self.assertTrue(coalescer.wait_idle(timeout=3.0))
        self.assertEqual(max_concurrent, 1)
        self.assertEqual(runs, [1, 4])

        # Errors in callbacks are handled cleanly without deadlocking wait_idle
        def _boom() -> None:
            raise RuntimeError("synthetic watcher error")

        coalescer.submit("save_err", _boom)
        self.assertTrue(coalescer.wait_idle(timeout=3.0))
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0][0], "save_err")


if __name__ == "__main__":
    unittest.main()
