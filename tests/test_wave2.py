"""Wave 2 (P5-P7 + multi-emulator parser) unit tests using temp dirs and synthetic fixtures only.

Never touches real Windows Registry keys, real Ubisoft Connect files, real Achievement Watcher
directories, or any real game installation folders.
"""

from __future__ import annotations

import json
import os
import stat
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, Dict, List

from adapters.goldberg_r2 import GoldbergR2Adapter
from adapters.lumaplay import InMemoryRegistryBackend, LumaPlayAdapter
from adapters.mini_uplay_r1 import MiniUplayR1Adapter
from adapters.rune_uplay import (
    RuneUplayAdapter,
    merge_rune_user_files,
    parse_keyvalues,
    parse_rune_achievements_cfg,
)
from adapters.ubisoft_spool import (
    UbisoftSpoolAdapter,
    is_steam_purchase,
    parse_ubisoft_spool_bytes,
)
from core.detector import diagnose_aw_compatibility, scan_game_folder
from core.dll_manager import DLLManager
from core.emu_formats import (
    decode_rld_blob,
    is_unambiguous_rld_blob,
    parse_emulator_save_file,
    parse_ini_save,
    parse_json_save,
    parse_razor1911_file,
    parse_sse_stats_bin,
    parse_tenoke_user_stats_ini,
    read_sibling_stats_ini,
)
from core.file_deployer import FileDeployer, compute_sha256
from core.gse_writer import GSESavesWriter, normalize_unix_timestamp
from core.ini_manager import IniDocument, IniManager, validate_ini_file, validate_ini_text
from core.mapper import (
    align_uplay_snapshot,
    build_objective_resolver,
    merge_uplay_snapshot_entries,
    normalize_uplay_schema_with_aliases,
)
from core.registry_manager import (
    DEFAULT_LUMAPLAY_ACCOUNT,
    InMemoryReadWriteRegistryBackend,
    LumaPlayRegistryManager,
    normalize_install_dir,
)
import main as hub_main
from core.uplay_catalogue import (
    NetworkCircuitBreaker,
    SteamCandidate,
    UplaySteamCatalogue,
    choose_candidate,
    clean_product_name,
)


def _encode_varint(value: int) -> bytes:
    out = bytearray()
    v = int(value)
    while True:
        chunk = v & 0x7F
        v >>= 7
        if v:
            out.append(chunk | 0x80)
        else:
            out.append(chunk)
            break
    return bytes(out)


def _encode_spool_entry(ach_id: int, earned_time: int) -> bytes:
    inner = (
        bytes([(1 << 3) | 0])
        + _encode_varint(ach_id)
        + bytes([(2 << 3) | 0])
        + _encode_varint(earned_time)
    )
    return bytes([(1 << 3) | 2]) + _encode_varint(len(inner)) + inner


def _make_sample_game(include_actions_key: bool = False) -> Dict[str, Any]:
    return {
        "slug": "far_cry_5",
        "name": "Far Cry 5",
        "generation": "R1",
        "arch": "x64",
        "exe": "FarCry5.exe",
        "uplay_ids": ["1803", "4311"],
        "steam_appid": "552520",
        "key_prefix": "FC5_ACH_",
        "zero_pad": 0,
        "include_actions_key": include_actions_key,
        "achievements": {
            "1": {"api": "FC5_ACH_1", "name": "The Spark", "desc": "Complete the intro."},
            "7": {"api": "FC5_ACH_7", "name": "Hope County", "desc": "Liberate a region."},
        },
    }


class _FakeEventWatcher:
    """In-memory deterministic stand-in for WinRegEventWatcher."""

    def __init__(self, on_first_wait=None) -> None:
        self.opened = False
        self.closed = False
        self.wait_calls = 0
        self._on_first_wait = on_first_wait

    @property
    def watch_mode(self) -> str:
        return "reg-notify"

    def open(self) -> bool:
        self.opened = True
        return True

    def wait_for_change(self, stop_event: threading.Event, timeout_sec: float = 1.0) -> bool:
        self.wait_calls += 1
        if self.wait_calls == 1 and self._on_first_wait is not None:
            self._on_first_wait()
            return True
        stop_event.set()
        return False

    def close(self) -> None:
        self.closed = True


class TestP5TimestampAndReadOnlyHardening(unittest.TestCase):
    def test_normalize_unix_timestamp_all_units(self) -> None:
        self.assertEqual(normalize_unix_timestamp(1750000000, fallback=0), 1750000000)
        self.assertEqual(normalize_unix_timestamp(1750000000000, fallback=0), 1750000000)
        # Microseconds (AW Next #212)
        self.assertEqual(normalize_unix_timestamp(1795000000000000, fallback=0), 1795000000)
        # Nanoseconds
        self.assertEqual(normalize_unix_timestamp(1750000000000000000, fallback=0), 1750000000)
        # Invalid / out-of-range
        self.assertEqual(normalize_unix_timestamp(-5, fallback=0), 0)
        self.assertEqual(normalize_unix_timestamp(float("nan"), fallback=0), 0)
        self.assertEqual(normalize_unix_timestamp("bad", fallback=42), 42)
        self.assertEqual(normalize_unix_timestamp(True, fallback=0), 0)

    def test_atomic_write_clears_readonly_attribute_and_reads_bom(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gse_root = Path(tmp) / "GSE Saves"
            target = gse_root / "552520" / "achievements.json"
            target.parent.mkdir(parents=True, exist_ok=True)
            # Write UTF-8 BOM JSON and set read-only flag (simulating AW Next #60)
            target.write_bytes(
                b'\xef\xbb\xbf{"FC5_ACH_1": {"earned": true, "earned_time": 1700000000000}}\n'
            )
            os.chmod(target, stat.S_IREAD)
            try:
                writer = GSESavesWriter(gse_saves_root=gse_root)
                res_existing = writer.record_unlock("552520", "FC5_ACH_1", earned_time=1799999999)
                self.assertEqual(res_existing.status, "already_earned")
                self.assertEqual(res_existing.earned_time, 1700000000)

                res_new = writer.record_unlock("552520", "FC5_ACH_7", earned_time=1795000000000000)
                self.assertEqual(res_new.status, "written")
                self.assertEqual(res_new.earned_time, 1795000000)

                saved = json.loads(target.read_text(encoding="utf-8"))
                self.assertTrue(saved["FC5_ACH_1"]["earned"])
                self.assertTrue(saved["FC5_ACH_7"]["earned"])
                self.assertEqual(saved["FC5_ACH_7"]["earned_time"], 1795000000)
            finally:
                if target.exists():
                    os.chmod(target, stat.S_IWRITE | stat.S_IREAD)

    def test_gse_read_relock_reset_and_write_raw_with_mirror(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gse_root = Path(tmp) / "GSE Saves"
            mirror_root = Path(tmp) / "Goldberg SteamEmu Saves"
            writer = GSESavesWriter(
                gse_saves_root=gse_root,
                mirror_goldberg_steam=True,
                goldberg_steam_root=mirror_root,
            )
            writer.record_unlock("552520", "FC5_ACH_1", earned_time=1750000000)
            writer.record_unlock("552520", "FC5_ACH_7", earned_time=1750000100)

            cur = writer.read_achievements("552520")
            self.assertEqual(set(cur.keys()), {"FC5_ACH_1", "FC5_ACH_7"})

            rel = writer.relock_achievement("552520", "FC5_ACH_1")
            self.assertEqual(rel.status, "relocked")
            self.assertFalse(writer.read_achievements("552520")["FC5_ACH_1"]["earned"])
            mirror_data = json.loads((mirror_root / "552520" / "achievements.json").read_text("utf-8"))
            self.assertFalse(mirror_data["FC5_ACH_1"]["earned"])

            count = writer.reset_game_achievements("552520", remove_file=False)
            self.assertEqual(count, 2)
            self.assertFalse(writer.read_achievements("552520")["FC5_ACH_7"]["earned"])

            writer.write_raw_achievements("552520", {"CUSTOM_1": {"earned": True, "earned_time": 1760000000}})
            self.assertIn("CUSTOM_1", writer.read_achievements("552520"))


class TestP5LumaPlayEventWatcherAndActions(unittest.TestCase):
    def test_actions_opt_in_vs_default_ignore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            writer = GSESavesWriter(gse_saves_root=Path(tmp) / "GSE")
            backend = InMemoryRegistryBackend(
                {
                    r"Software\LumaPlay\c91c91c9-1c91-c91c-91c9-1c91c91c91c9\1803\Achievements": {
                        "ACH_7": 1,
                        "ACH_7_Report": 1,
                    },
                    r"Software\LumaPlay\c91c91c9-1c91-c91c-91c9-1c91c91c91c9\1803\Actions": {
                        "Action_1": 1,
                        "Action_2": 0,
                    },
                }
            )
            adapter = LumaPlayAdapter(backend=backend, use_event_watcher=False)

            # Default: Actions\Action_1 ignored
            res_default = adapter.sync_existing(_make_sample_game(include_actions_key=False), writer)
            self.assertEqual([r.api_key for r in res_default], ["FC5_ACH_7"])

            # Opt-in: Actions\Action_1 captured; Action_2=0 and ACH_7_Report still ignored
            adapter.reset()
            res_optin = adapter.sync_existing(_make_sample_game(include_actions_key=True), writer)
            self.assertEqual(sorted(r.api_key for r in res_optin), ["FC5_ACH_1", "FC5_ACH_7"])

    def test_event_driven_watch_live_wakes_and_closes_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            writer = GSESavesWriter(gse_saves_root=Path(tmp) / "GSE")
            backend = InMemoryRegistryBackend(
                {r"Software\LumaPlay\acct1\1803\Achievements": {"ACH_1": 0}}
            )

            def _trigger_unlock() -> None:
                backend.set_key(r"Software\LumaPlay\acct1\1803\Achievements", {"ACH_1": 1})

            fake_ev = _FakeEventWatcher(on_first_wait=_trigger_unlock)
            logs: List[str] = []
            adapter = LumaPlayAdapter(
                backend=backend,
                on_log=logs.append,
                event_watcher=fake_ev,
            )
            stop_ev = threading.Event()
            adapter.watch_live(_make_sample_game(), writer, stop_ev, poll_interval=0.2)

            self.assertTrue(fake_ev.opened)
            self.assertTrue(fake_ev.closed)
            self.assertEqual(adapter.watch_mode, "reg-notify")
            saved = json.loads((Path(tmp) / "GSE" / "552520" / "achievements.json").read_text("utf-8"))
            self.assertTrue(saved["FC5_ACH_1"]["earned"])


class TestP5UbisoftSpoolAndRuneAdapters(unittest.TestCase):
    def test_spool_protobuf_dedup_ms_normalization_and_first_unlock(self) -> None:
        raw = (
            _encode_spool_entry(7, 1750000000000)
            + _encode_spool_entry(7, 1740000000)  # earlier timestamp wins
            + bytes([(9 << 3) | 0]) + _encode_varint(12345)  # unknown varint skipped
        )
        records = parse_ubisoft_spool_bytes(raw)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].achievement_id, 7)
        self.assertEqual(records[0].earned_time, 1740000000)

        with tempfile.TemporaryDirectory() as tmp:
            spool_root = Path(tmp) / "spool"
            acct_dir = spool_root / "acct-uuid"
            acct_dir.mkdir(parents=True)
            writer = GSESavesWriter(gse_saves_root=Path(tmp) / "GSE")
            adapter = UbisoftSpoolAdapter(spool_root=spool_root, stability_check=False)
            game = _make_sample_game()

            # 0% state: no spool file yet (AW Next #152)
            self.assertEqual(adapter.poll_once(game, writer), [])

            # First unlock creates <uplayId>.spool mid-session
            (acct_dir / "1803.spool").write_bytes(_encode_spool_entry(1, 1755000000))
            res = adapter.poll_once(game, writer)
            self.assertEqual(len(res), 1)
            self.assertEqual(res[0].api_key, "FC5_ACH_1")
            self.assertEqual(res[0].earned_time, 1755000000)

            # Copied-in spool with >10 unlocks seeds silently without flooding
            flood_bytes = b"".join(_encode_spool_entry(i, 1755000000 + i) for i in range(1, 16))
            (acct_dir / "4311.spool").write_bytes(flood_bytes)
            res_flood = adapter.poll_once(game, writer)
            self.assertEqual(res_flood, [])

    def test_is_steam_purchase_detection(self) -> None:
        self.assertTrue(is_steam_purchase(config_metadata={"third_party_platform": {"name": "Steam"}}))
        self.assertTrue(is_steam_purchase(game_dir=Path(r"C:\SteamLibrary\steamapps\common\FarCry5")))
        self.assertFalse(is_steam_purchase(game_dir=Path(r"E:\Ubisoft\The Division 2")))

    def test_rune_keyvalues_multi_user_merge_and_malformed_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rune_root = Path(tmp) / "RUNE"
            u1 = rune_root / "userA" / "1803" / "achievements.cfg"
            u2 = rune_root / "userB" / "1803" / "achievements.cfg"
            u1.parent.mkdir(parents=True)
            u2.parent.mkdir(parents=True)
            u1.write_text(
                '"achievements"\n{\n  "007"\n  {\n    "earned" "1"\n    "time" "1750002000"\n  }\n}\n',
                encoding="utf-8",
            )
            u2.write_text(
                '"achievements"\n{\n  "7"\n  {\n    "earned" "1"\n    "time" "1750001000"\n  }\n}\n',
                encoding="utf-8",
            )

            merged = merge_rune_user_files([u1, u2])
            self.assertEqual(merged["7"], (True, 1750001000))

            # Malformed unterminated string returns valid=False cleanly
            bad = parse_rune_achievements_cfg('"achievements" { "7" { "earned" "1 } }')
            self.assertFalse(bad.valid)
            self.assertIn("Unterminated", bad.error or "")

            # Live adapter sync
            writer = GSESavesWriter(gse_saves_root=Path(tmp) / "GSE")
            adapter = RuneUplayAdapter(rune_root=rune_root, stability_check=False)
            res = adapter.sync_existing(_make_sample_game(), writer)
            self.assertEqual(len(res), 1)
            self.assertEqual(res[0].api_key, "FC5_ACH_7")
            self.assertEqual(res[0].earned_time, 1750001000)

    def test_r1_and_r2_bom_json_and_microsecond_timestamp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            r1_root = Path(tmp) / "R1"
            r2_root = Path(tmp) / "R2"
            (r1_root / "1803").mkdir(parents=True)
            (r2_root / "1803").mkdir(parents=True)
            (r1_root / "1803" / "achievements.json").write_bytes(
                b'\xef\xbb\xbf{"1": {"earned": true, "earned_time": 1795000000000000}}'
            )
            (r2_root / "1803" / "achievements.json").write_bytes(
                b'\xef\xbb\xbf{"7": {"earned": true, "earned_time": 1795000000000}}'
            )
            writer = GSESavesWriter(gse_saves_root=Path(tmp) / "GSE")
            r1_res = MiniUplayR1Adapter(saves_root=r1_root).sync_existing(_make_sample_game(), writer)
            r2_res = GoldbergR2Adapter(saves_root=r2_root).sync_existing(_make_sample_game(), writer)
            self.assertEqual(r1_res[0].earned_time, 1795000000)
            self.assertEqual(r2_res[0].earned_time, 1795000000)


class TestP6CatalogueAliasesAndMultiEmulatorFormats(unittest.TestCase):
    def test_catalogue_siblings_strict_auto_map_and_circuit_breaker(self) -> None:
        cat = UplaySteamCatalogue()
        self.assertEqual(cat.steam_appid_for_uplay("828"), "243470")
        self.assertEqual(set(cat.siblings_for_uplay("273")), {"273", "437", "441", "442"})
        self.assertEqual(clean_product_name("Assassin's Creed® IV Black Flag (Steam)"), "assassin s creed iv black flag")

        cands = [
            SteamCandidate("298110", "Far Cry 4"),
            SteamCandidate("999001", "Far Cry 4 - Season Pass"),
            SteamCandidate("999002", "Far Cry 4 Remastered"),
        ]
        hit = choose_candidate("Far Cry 4 (Steam)", cands)
        self.assertIsNotNone(hit)
        self.assertEqual(hit.steam_appid, "298110")

        # Rejects non-base products & edition mismatches & ambiguity
        self.assertIsNone(choose_candidate("Far Cry 4 Demo", cands))
        self.assertIsNone(choose_candidate("Far Cry 4 History Edition", cands))
        self.assertIsNone(
            choose_candidate(
                "Ambiguous Title",
                [SteamCandidate("1", "Ambiguous Title"), SteamCandidate("2", "Ambiguous Title")],
            )
        )

        # Circuit breaker + 7-day disk cache
        now = [1000.0]
        cb = NetworkCircuitBreaker(cooldown_sec=60.0, clock=lambda: now[0])
        with tempfile.TemporaryDirectory() as tmp:
            cache_file = Path(tmp) / "vault_cache.json"
            cat_cached = UplaySteamCatalogue(cache_path=cache_file, circuit_breaker=cb)
            calls = [0]

            def _failing(_url: str, _to: float) -> bytes:
                calls[0] += 1
                raise OSError("offline")

            self.assertEqual(cat_cached.fetch_ubisoft_vault_titles(fetcher=_failing, now_ts=1000.0), {})
            # Second call skipped while circuit open
            self.assertEqual(cat_cached.fetch_ubisoft_vault_titles(fetcher=_failing, now_ts=1010.0), {})
            self.assertEqual(calls[0], 1)

            # After cooldown, succeeds and writes disk cache
            now[0] = 1100.0
            payload = json.dumps({"products": [{"uplayId": "6100", "title": "Assassin's Creed Mirage"}]}).encode("utf-8")
            titles = cat_cached.fetch_ubisoft_vault_titles(fetcher=lambda _u, _t: payload, now_ts=1100.0)
            self.assertEqual(titles, {"6100": "Assassin's Creed Mirage"})
            self.assertTrue(cache_file.is_file())

    def test_uplay_name_aliases_and_snapshot_alignment(self) -> None:
        schema = [
            {"name": "ACBF_Ach_1", "displayName": "Heroes Aren't Born"},
            {"name": "ACBF_Ach_2", "displayName": "Good While It Lasted"},
        ]
        norm = normalize_uplay_schema_with_aliases(schema)
        self.assertEqual(norm[0]["name"], "1")
        self.assertEqual(norm[0]["uplayNameAliases"], ["ACBF_Ach_1"])

        # Collision guard: two entries mapping to "1" keep original names
        colliding = [{"name": "A_Ach_1"}, {"name": "B_Ach_1"}]
        norm_col = normalize_uplay_schema_with_aliases(colliding)
        self.assertEqual([e["name"] for e in norm_col], ["A_Ach_1", "B_Ach_1"])

        resolver = build_objective_resolver(["ACBF_Ach_1", "ACBF_Ach_2"])
        aligned = align_uplay_snapshot(
            {
                "ACH_1": {"earned": True, "earned_time": 1750005000, "progress": 5},
                "ACBF_Ach_1": {"earned": True, "earned_time": 1750001000, "progress": 10},
            },
            resolver,
        )
        self.assertEqual(list(aligned.keys()), ["ACBF_Ach_1"])
        self.assertEqual(aligned["ACBF_Ach_1"]["earned_time"], 1750001000)
        self.assertEqual(aligned["ACBF_Ach_1"]["progress"], 10)
        merged = merge_uplay_snapshot_entries({"earned": False, "earned_time": 0}, {"earned": True, "earned_time": 1750000000000})
        self.assertEqual(merged["earned_time"], 1750000000)

    def test_multi_emulator_formats_codex_rld_3dm_ali213_tenoke_sse_razor_cream(self) -> None:
        # 1. CODEX / RUNE (incl. progress == max_progress without Achieved=1)
        codex_ini = """
        [SteamAchievements]
        Count=2
        [ACH_FIRST]
        Achieved=1
        UnlockTime=1750000100
        [ACH_COUNTER]
        CurProgress=80.43
        MaxProgress=80
        """
        codex = parse_ini_save(codex_ini)
        self.assertTrue(codex["ACH_FIRST"].achieved)
        self.assertEqual(codex["ACH_FIRST"].unlock_time, 1750000100)
        self.assertTrue(codex["ACH_COUNTER"].achieved)

        # 2. RELOADED (RLD! 5-byte LE uint32 hex blob)
        ts = 1700000000
        rld_ts_blob = struct.pack("<I", ts).hex() + "00"
        rld_one_blob = struct.pack("<I", 1).hex() + "00"
        self.assertEqual(decode_rld_blob(rld_ts_blob), ts)
        self.assertTrue(is_unambiguous_rld_blob(rld_ts_blob))
        self.assertFalse(is_unambiguous_rld_blob("1700000000"))  # pure decimal safety
        rld_ini = f"[ACH_RLD]\nState={rld_one_blob}\nTime={rld_ts_blob}\n"
        rld = parse_ini_save(rld_ini)
        self.assertTrue(rld["ACH_RLD"].achieved)
        self.assertEqual(rld["ACH_RLD"].unlock_time, ts)

        # 3. 3DM ([State]=0101 + [Time]=RLD blob)
        dm_ini = f"[State]\nACH_3DM=0101\nACH_LOCKED=0000\n[Time]\nACH_3DM={rld_ts_blob}\n"
        dm = parse_ini_save(dm_ini)
        self.assertIn("ACH_3DM", dm)
        self.assertNotIn("ACH_LOCKED", dm)
        self.assertEqual(dm["ACH_3DM"].unlock_time, ts)

        # 4. ALI213 (including HaveHaveAchievedTime typo)
        ali_ini = "[ACH01]\nHaveAchieved=1\nHaveHaveAchievedTime=1750000200\n"
        ali = parse_ini_save(ali_ini)
        self.assertTrue(ali["ACH01"].achieved)
        self.assertEqual(ali["ACH01"].unlock_time, 1750000200)

        # 5. HOODLUM
        hood_ini = "[Achievements]\nH_1=1\nH_2=0\n[AchievementsUnlockTimes]\nH_1=1750000300\n"
        hood = parse_ini_save(hood_ini)
        self.assertTrue(hood["H_1"].achieved)
        self.assertFalse(hood["H_2"].achieved)

        # 6. TENOKE
        tenoke_ini = (
            '[STATS]\n"kills" = 15,\n[ACHIEVEMENTS]\n'
            '"dispatch_10" = {unlocked = true, time = 1791251087}\n'
            '"kills" = {unlocked = false, time = 0}\n'
        )
        tenoke = parse_tenoke_user_stats_ini(tenoke_ini)
        self.assertTrue(tenoke["dispatch_10"].achieved)
        self.assertEqual(tenoke["dispatch_10"].unlock_time, 1791251087)
        self.assertEqual(tenoke["kills"].cur_progress, 15.0)

        # 7. CreamAPI 7-digit timestamp
        cream = parse_ini_save("[C_1]\nAchieved=1\nunlocktime=1750000\n")
        self.assertEqual(cream["C_1"].unlock_time, 1750000000)

        # 8. RAZOR1911 & SKIDROW & Goldberg BOM JSON
        razor = parse_razor1911_file("ACH_R1 1 1750000400\nACH_R2 0 0\n")
        self.assertTrue(razor["ACH_R1"].achieved)
        self.assertFalse(razor["ACH_R2"].achieved)

        skid = parse_ini_save("[ACHIEVE_DATA]\nSK_1=1\nSK_2=0\n")
        self.assertTrue(skid["SK_1"].achieved)
        self.assertFalse(skid["SK_2"].achieved)

        gse = parse_json_save('\ufeff{"G_1": {"earned": true, "earned_time": 1750000500}}')
        self.assertTrue(gse["G_1"].achieved)
        self.assertEqual(gse["G_1"].unlock_time, 1750000500)

        # 9. SmartSteamEmu stats.bin (24-byte records, reversed CRC32, skips value > 1 stats)
        rec_ach = bytes.fromhex("78563412") + b"\x00\x00\x00\x00" + struct.pack("<i", 1750000600) + b"\x00" * 8 + struct.pack("<i", 1)
        rec_stat = bytes.fromhex("11223344") + b"\x00\x00\x00\x00" + struct.pack("<i", 1750000600) + b"\x00" * 8 + struct.pack("<i", 100)
        sse_bin = struct.pack("<i", 2) + rec_ach + rec_stat
        sse_list = parse_sse_stats_bin(sse_bin)
        self.assertEqual(len(sse_list), 1)
        self.assertEqual(sse_list[0].crc, "12345678")
        self.assertEqual(sse_list[0].unlock_time, 1750000600)

        # 10. Unified file dispatch + sibling Stats.ini
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "stats.bin"
            p.write_bytes(sse_bin)
            parsed = parse_emulator_save_file(p)
            self.assertIn("12345678", parsed)

            (Path(tmp) / "Stats.ini").write_text("[UserStats]\nEnemiesKilled=42\n", encoding="utf-8")
            self.assertEqual(read_sibling_stats_ini(Path(tmp))["enemieskilled"], 42.0)


class TestP7GameDoctorAndAWCompatibility(unittest.TestCase):
    def test_watch_dogs_signature_warning_and_aw_compatibility_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            game_dir = Path(tmp) / "Watch_Dogs"
            game_dir.mkdir()
            (game_dir / "Watch_Dogs.exe").write_bytes(b"MZ" + b"\x00" * 64)
            res = scan_game_folder(game_dir, {"games": []})
            self.assertTrue(any("digital signature" in n.lower() for n in res.notes))

            appdata = Path(tmp) / "AppData"
            aw168_ini = appdata / "Achievement Watcher" / "cfg" / "options.ini"
            awnext_ini = appdata / "Achievement Watcher Next" / "cfg" / "options.ini"
            aw168_ini.parent.mkdir(parents=True)
            awnext_ini.parent.mkdir(parents=True)
            aw168_ini.write_text("[achievement_source]\nlumaPlay = true\n", encoding="utf-8")
            awnext_ini.write_text("[achievement_source]\nlumaPlay = true\n", encoding="utf-8")

            report = diagnose_aw_compatibility(appdata_root=appdata, mirror_goldberg=False)
            self.assertTrue(report.aw_168_detected)
            self.assertTrue(report.aw_next_detected)
            self.assertTrue(report.aw_168_lumaplay_enabled)
            self.assertTrue(report.aw_next_lumaplay_enabled)
            self.assertEqual(len(report.warnings), 3)

    def test_background_watchers_remain_readonly_on_registry(self) -> None:
        project_root = Path(__file__).resolve().parent.parent
        checked = [
            project_root / "adapters" / "lumaplay.py",
            project_root / "adapters" / "ubisoft_spool.py",
            project_root / "adapters" / "rune_uplay.py",
            project_root / "adapters" / "mini_uplay_r1.py",
            project_root / "adapters" / "goldberg_r2.py",
            project_root / "core" / "detector.py",
            project_root / "core" / "uplay_catalogue.py",
            project_root / "core" / "emu_formats.py",
        ]
        for path in checked:
            src = path.read_text(encoding="utf-8")
            for forbidden in ("KEY_WRITE", "SetValue", "CreateKey", "DeleteKey", "DeleteValue"):
                self.assertNotIn(forbidden, src, f"Forbidden Registry write token {forbidden} found in {path.name}")


class TestUnrestrictedReadWriteMode(unittest.TestCase):
    @staticmethod
    def _make_pe(path: Path, machine: int, is_dll: bool, payload: bytes = b"") -> Path:
        dos = bytearray(0x80)
        dos[0:2] = b"MZ"
        struct.pack_into("<I", dos, 0x3C, 0x80)
        coff = bytearray(24)
        coff[0:4] = b"PE\x00\x00"
        struct.pack_into("<H", coff, 4, machine)
        struct.pack_into("<H", coff, 22, 0x2000 if is_dll else 0x0002)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(bytes(dos) + bytes(coff) + payload)
        return path

    def test_unrestricted_ini_validation_and_readonly_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ini_path = Path(tmp) / "LumaPlay.ini"
            raw = (
                "[Player]\nPlayerName = Tester\nAccountId = c91c91c9-1c91-c91c-91c9-1c91c91c91c9\n"
                "[Settings]\nUnlockAllDLC = true\n"
            )
            val = validate_ini_text(raw)
            self.assertTrue(val.valid)
            self.assertEqual(val.restricted_items, [])

            mgr = IniManager()
            mgr.save(IniDocument.parse(raw), ini_path, create_backup=False)
            os.chmod(ini_path, stat.S_IREAD)
            try:
                mgr.edit_entries(ini_path, "Player", {"PlayerName": "Updated"}, create_backup=True)
                self.assertEqual(mgr.load(ini_path).get("Player", "PlayerName"), "Updated")
                self.assertTrue(ini_path.with_suffix(".ini.bak").is_file())
            finally:
                if ini_path.exists():
                    os.chmod(ini_path, stat.S_IWRITE | stat.S_IREAD)

    def test_unrestricted_dll_deploy_folder_deploy_readonly_and_backup_sorting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            game_dir = root / "Game"
            self._make_pe(game_dir / "Game.exe", 0x8664, is_dll=False)
            existing_dll = self._make_pe(game_dir / "upc_r2_loader64.dll", 0x8664, is_dll=True, payload=b"ORIG")
            orig_hash = compute_sha256(existing_dll)
            os.chmod(existing_dll, stat.S_IREAD)

            new_dll = self._make_pe(root / "src" / "upc_r2_loader64.dll", 0x8664, is_dll=True, payload=b"NEW")
            dll_mgr = DLLManager(state_dir=root / "dll_state")
            try:
                rec = dll_mgr.install_dll(new_dll, game_dir, confirmed=True)
                self.assertEqual(rec.status, "completed")
                self.assertEqual(compute_sha256(existing_dll), compute_sha256(new_dll))

                # Rollback restores original read-only target cleanly
                dll_mgr.rollback_deployment(rec.deployment_id, confirmed=True)
                self.assertEqual(compute_sha256(existing_dll), orig_hash)
            finally:
                if existing_dll.exists():
                    os.chmod(existing_dll, stat.S_IWRITE | stat.S_IREAD)

            # Recursive deploy_folder (including LumaPlayFiles\ subfolder) + backup sorting
            pkg = root / "pkg"
            (pkg / "LumaPlayFiles").mkdir(parents=True)
            (pkg / "LumaPlay.ini").write_text("[Player]\nName=A\n", encoding="utf-8")
            (pkg / "LumaPlayFiles" / "UbiAPI.dll").write_bytes(b"UBI_V2")

            # Pre-existing read-only file inside subfolder to verify per-file backup & RO clear
            (game_dir / "LumaPlayFiles").mkdir(parents=True)
            old_ubi = game_dir / "LumaPlayFiles" / "UbiAPI.dll"
            old_ubi.write_bytes(b"UBI_V1")
            os.chmod(old_ubi, stat.S_IREAD)

            deployer = FileDeployer(backup_root=root / "backups")
            try:
                batch = deployer.deploy_folder(pkg, game_dir, create_backup=True, dry_run=False, confirmed=True)
                self.assertEqual(batch.completed_count, 2)
                self.assertEqual(old_ubi.read_bytes(), b"UBI_V2")
                self.assertTrue((game_dir / "LumaPlay.ini").is_file())

                backups = deployer.list_backups()
                self.assertEqual(len(backups), 1)
                self.assertEqual(backups, sorted(backups, key=lambda b: (b.timestamp, b.backup_id)))

                # Restore latest backup recovers UBI_V1
                deployer.restore_backup(backups[-1].backup_id, confirmed=True)
                self.assertEqual(old_ubi.read_bytes(), b"UBI_V1")
            finally:
                if old_ubi.exists():
                    os.chmod(old_ubi, stat.S_IWRITE | stat.S_IREAD)

    def test_mocked_lumaplay_registry_read_write_helpers(self) -> None:
        backend = InMemoryReadWriteRegistryBackend()
        reg_mgr = LumaPlayRegistryManager(backend=backend)

        acct = reg_mgr.resolve_account()
        self.assertEqual(acct, DEFAULT_LUMAPLAY_ACCOUNT)

        r1 = reg_mgr.set_achievement_dword(acct, "273", "45", value=1)
        self.assertEqual(r1.value_name, "ACH_45")
        self.assertEqual(r1.value, 1)
        reg_mgr.set_achievement_dword(acct, "273", "ACH_1", value=1)
        self.assertEqual(reg_mgr.read_achievements(acct, "273"), {"ACH_45": 1, "ACH_1": 1})

        # Delete one value
        del_res = reg_mgr.delete_achievement_value(acct, "273", 45)
        self.assertEqual(del_res.affected_count, 1)
        self.assertEqual(reg_mgr.read_achievements(acct, "273"), {"ACH_1": 1})

        # Reset remaining to 0
        rst = reg_mgr.reset_game_achievements(acct, "273", delete_values=False)
        self.assertEqual(rst.affected_count, 1)
        self.assertEqual(reg_mgr.read_achievements(acct, "273"), {"ACH_1": 0})

        # HKLM Ubisoft Launcher InstallDir set & read
        self.assertIsNone(reg_mgr.get_ubisoft_launcher_install_dir())
        reg_mgr.set_ubisoft_launcher_install_dir("C:\\")
        self.assertEqual(reg_mgr.get_ubisoft_launcher_install_dir(), "C:\\")

    def test_install_dir_normalization_slashes_and_drive_roots(self) -> None:
        self.assertEqual(normalize_install_dir("C:"), "C:\\")
        self.assertEqual(normalize_install_dir("C:/"), "C:\\")
        self.assertEqual(normalize_install_dir("C:\\\\"), "C:\\")
        self.assertEqual(normalize_install_dir("d:"), "D:\\")
        self.assertEqual(
            normalize_install_dir("C:/Program Files (x86)/Ubisoft\\Ubisoft Game Launcher/"),
            r"C:\Program Files (x86)\Ubisoft\Ubisoft Game Launcher",
        )
        with self.assertRaises(ValueError):
            normalize_install_dir("   ")

        backend = InMemoryReadWriteRegistryBackend()
        reg_mgr = LumaPlayRegistryManager(backend=backend)
        res = reg_mgr.set_ubisoft_launcher_install_dir("D:/Games/Ubisoft Connect/")
        self.assertEqual(res.value, r"D:\Games\Ubisoft Connect")
        self.assertEqual(reg_mgr.get_ubisoft_launcher_install_dir(), r"D:\Games\Ubisoft Connect")

    def test_ini_bom_double_slash_comments_and_urls_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ini_path = root / "upc_r2.ini"
            raw_text = (
                "// Top-level C++ style comment\n"
                "  // Indented C++ style comment\n"
                "; Semicolon comment\n"
                "\n"
                "[Settings]\n"
                "ApiUrl = http://localhost:8080/uplay//v1\n"
                "Mirror = https://example.com/schema\n"
                "PlayerName = OldPlayer\n"
            )
            ini_path.write_bytes(b"\xef\xbb\xbf" + raw_text.encode("utf-8"))

            val = validate_ini_file(ini_path)
            self.assertTrue(val.valid, msg=f"Unexpected validation errors: {val.errors}")
            self.assertEqual(val.key_count, 3)

            mgr = IniManager()
            doc = mgr.load(ini_path)
            self.assertEqual(doc.get("Settings", "ApiUrl"), "http://localhost:8080/uplay//v1")
            self.assertEqual(doc.get("Settings", "Mirror"), "https://example.com/schema")

            mgr.edit_entries(ini_path, "Settings", {"PlayerName": "NewPlayer"}, create_backup=True)
            saved_text = ini_path.read_text(encoding="utf-8")
            self.assertIn("// Top-level C++ style comment", saved_text)
            self.assertIn("  // Indented C++ style comment", saved_text)
            self.assertIn("; Semicolon comment", saved_text)
            self.assertIn("\n\n[Settings]\n", saved_text)
            self.assertIn("ApiUrl = http://localhost:8080/uplay//v1", saved_text)
            self.assertIn("Mirror = https://example.com/schema", saved_text)
            self.assertIn("PlayerName = NewPlayer", saved_text)

            exported = root / "exported.ini"
            mgr.export_ini(ini_path, exported)
            self.assertEqual(exported.read_text(encoding="utf-8"), saved_text)

    def test_deploy_folder_full_rollback_preserves_unrelated_and_cleans_empty_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            game_dir = root / "GameDir"
            game_dir.mkdir()

            # Pre-existing unrelated files & directories
            unrelated_root = game_dir / "unrelated_save.dat"
            unrelated_root.write_bytes(b"KEEP_ME")
            pre_dir = game_dir / "LumaPlayFiles"
            pre_dir.mkdir()
            orig_ubi = pre_dir / "UbiAPI.dll"
            orig_ubi.write_bytes(b"ORIGINAL_UBI_DLL")
            os.chmod(orig_ubi, stat.S_IREAD)
            unrelated_in_pre = pre_dir / "user_notes.txt"
            unrelated_in_pre.write_text("keep", encoding="utf-8")

            # Source package containing replaced file, new root file, and nested new subfolders
            pkg = root / "Pkg"
            (pkg / "LumaPlayFiles").mkdir(parents=True)
            (pkg / "LumaPlayFiles" / "UbiAPI.dll").write_bytes(b"NEW_UBI_DLL")
            (pkg / "LumaPlay.ini").write_text("[Player]\nName=Hero\n", encoding="utf-8")
            (pkg / "Extra" / "Deep").mkdir(parents=True)
            (pkg / "Extra" / "Deep" / "plugin.cfg").write_text("k=v\n", encoding="utf-8")

            deployer = FileDeployer(backup_root=root / "backups")
            dll_deployer = FileDeployer(backup_root=root / "dll_backups")

            # Earlier standalone backup to verify latest-restore candidate selection
            standalone_src = root / "standalone.txt"
            standalone_src.write_text("S2", encoding="utf-8")
            standalone_dst = game_dir / "standalone.txt"
            standalone_dst.write_text("S1", encoding="utf-8")
            deployer.deploy_file(standalone_src, standalone_dst, mode="copy", create_backup=True, confirmed=True)

            try:
                batch = deployer.deploy_folder(pkg, game_dir, create_backup=True, dry_run=False, confirmed=True)
                self.assertIsNotNone(batch.batch_id)
                assert batch.batch_id is not None
                self.assertEqual(orig_ubi.read_bytes(), b"NEW_UBI_DLL")
                self.assertTrue((game_dir / "LumaPlay.ini").is_file())
                self.assertTrue((game_dir / "Extra" / "Deep" / "plugin.cfg").is_file())

                # Mark newly created file Read-Only to confirm rollback clears RO before deleting
                os.chmod(game_dir / "LumaPlay.ini", stat.S_IREAD)

                # Latest candidate must be the unrestored folder batch (not batch's internal file backup)
                selected = hub_main.select_latest_restore_candidate(deployer, dll_deployer)
                self.assertIsNotNone(selected)
                assert selected is not None
                self.assertEqual(selected[0], "batch")
                self.assertEqual(selected[1].batch_id, batch.batch_id)

                report = deployer.restore_folder_deployment(batch.batch_id, confirmed=True)
                self.assertEqual(report.status, "completed")
                self.assertEqual(report.errors, [])
                self.assertEqual(orig_ubi.read_bytes(), b"ORIGINAL_UBI_DLL")
                self.assertFalse((game_dir / "LumaPlay.ini").exists())
                self.assertFalse((game_dir / "Extra" / "Deep" / "plugin.cfg").exists())
                self.assertFalse((game_dir / "Extra" / "Deep").exists())
                self.assertFalse((game_dir / "Extra").exists())
                # Pre-existing dir and unrelated files untouched
                self.assertTrue(pre_dir.is_dir())
                self.assertEqual(unrelated_root.read_bytes(), b"KEEP_ME")
                self.assertEqual(unrelated_in_pre.read_text(encoding="utf-8"), "keep")

                # After batch is restored, latest candidate falls back to standalone backup
                next_selected = hub_main.select_latest_restore_candidate(deployer, dll_deployer)
                self.assertIsNotNone(next_selected)
                assert next_selected is not None
                self.assertEqual(next_selected[0], "file")
                self.assertEqual(Path(next_selected[1].original_path).name, "standalone.txt")
            finally:
                for p in (orig_ubi, game_dir / "LumaPlay.ini"):
                    if p.exists():
                        os.chmod(p, stat.S_IWRITE | stat.S_IREAD)

    def test_restore_folder_deployment_continues_on_single_file_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            game_dir = root / "GameDir"
            game_dir.mkdir()
            f_a = game_dir / "a.cfg"
            f_b = game_dir / "b.cfg"
            f_a.write_text("ORIG_A", encoding="utf-8")
            f_b.write_text("ORIG_B", encoding="utf-8")

            pkg = root / "Pkg"
            pkg.mkdir()
            (pkg / "a.cfg").write_text("NEW_A", encoding="utf-8")
            (pkg / "b.cfg").write_text("NEW_B", encoding="utf-8")
            (pkg / "c_new.cfg").write_text("BRAND_NEW", encoding="utf-8")

            deployer = FileDeployer(backup_root=root / "backups")
            batch = deployer.deploy_folder(pkg, game_dir, create_backup=True, confirmed=True)
            assert batch.batch_id is not None

            # Deliberately corrupt/delete the backup for a.cfg to trigger a single-file restore failure
            rec = deployer.get_folder_deployment(batch.batch_id)
            assert rec is not None
            for item in rec.replaced_files:
                if Path(item["original_path"]).name == "a.cfg":
                    bak_entry = deployer.get_backup(item["backup_id"])
                    assert bak_entry is not None
                    Path(bak_entry.backup_path).unlink()

            report = deployer.restore_folder_deployment(batch.batch_id, confirmed=True)
            self.assertEqual(report.status, "partial")
            self.assertEqual(len(report.errors), 1)
            self.assertIn("a.cfg", report.errors[0])
            # Remaining files were still restored/deleted cleanly
            self.assertEqual(f_b.read_text(encoding="utf-8"), "ORIG_B")
            self.assertFalse((game_dir / "c_new.cfg").exists())

    def test_uplay_id_auto_updates_on_game_change_and_allows_manual_override(self) -> None:
        class _FakeVar:
            def __init__(self, value: str = "") -> None:
                self._v = value

            def get(self) -> str:
                return self._v

            def set(self, value: str) -> None:
                self._v = value

        games = [
            {"slug": "ac4", "name": "AC4", "uplay_ids": ["273", "437"]},
            {"slug": "fc5", "name": "Far Cry 5", "uplay_ids": ["1803"]},
            {"slug": "no_uid", "name": "Custom", "uplay_ids": []},
        ]
        # Construct minimal stub bound to the real UbisoftAchHubGUI methods without creating a Tk window
        stub = object.__new__(hub_main.UbisoftAchHubGUI)
        stub.games = games
        stub.game_labels = ["AC4", "Far Cry 5", "Custom"]
        stub.selected_game_var = _FakeVar("AC4")
        stub.reg_uplay_id_var = _FakeVar("")
        stub.log_override_var = _FakeVar("")
        stub._refresh_game_summary = lambda: None
        stub._refresh_detected_save_folders = lambda: None
        stub._refresh_snapshots_list = lambda: None

        # Initial startup sync populates first uplay_id
        stub._sync_reg_uplay_id_for_current_game()
        self.assertEqual(stub.reg_uplay_id_var.get(), "273")

        # Manual user edit works freely
        stub.reg_uplay_id_var.set("437")
        self.assertEqual(stub.reg_uplay_id_var.get(), "437")

        # Switching game replaces old value with the new game's first uplay_id
        stub.selected_game_var.set("Far Cry 5")
        stub._on_game_changed()
        self.assertEqual(stub.reg_uplay_id_var.get(), "1803")

        # Switching to a game without uplay_ids clears stale ID instead of keeping "1803"
        stub.selected_game_var.set("Custom")
        stub._on_game_changed()
        self.assertEqual(stub.reg_uplay_id_var.get(), "")

        # Manual override after switching remains editable
        stub.reg_uplay_id_var.set("9999")
        self.assertEqual(stub.reg_uplay_id_var.get(), "9999")


if __name__ == "__main__":
    unittest.main()
