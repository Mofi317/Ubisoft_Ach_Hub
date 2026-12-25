"""Comprehensive unit & regression tests for v1.1.0 reliability, security, and diagnostics."""

from __future__ import annotations

import json
import logging
import queue
import struct
import sys
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import main as app_main
from adapters.lumaplay import LumaPlayDeploymentReport, rollback_lumaplay_deployment
from core.app_logger import APP_VERSION
from core.diagnostics import export_diagnostics_zip
from core.dll_manager import DLLManager
from core.file_deployer import BackupEntry, DeploymentResult, FileDeployer
from core.gse_writer import GSESavesWriter
from core.ini_manager import IniManager
from core.pe_detector import (
    GameFolderInspection,
    PE_MACHINE_X64,
    parse_pe,
)
from core.registry_manager import normalize_install_dir
from core.runtime_paths import RuntimePaths
from core.save_vault import SaveVault, SnapshotFileEntry, SnapshotMetadata
from core.version import VERSION_TUPLE, __version__


def _build_minimal_pe_bytes(machine: int = PE_MACHINE_X64, is_dll: bool = True) -> bytes:
    """Construct a tiny valid PE32/PE32+ binary for unit tests."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    is_64 = machine == PE_MACHINE_X64
    opt_magic = 0x20B if is_64 else 0x10B
    opt_size = 0xF0 if is_64 else 0xE0
    chars = 0x2022 if is_dll else 0x0022
    coff = struct.pack("<4sHHIIIHH", b"PE\x00\x00", machine, 0, 0, 0, 0, opt_size, chars)
    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, opt_magic)
    return bytes(dos) + coff + bytes(opt)


class TestV110Reliability(unittest.TestCase):
    # --- 1. Single Version Source ---

    def test_single_version_source_consistency(self) -> None:
        self.assertTrue(__version__)
        self.assertEqual(APP_VERSION, __version__)
        self.assertEqual(app_main.APP_VERSION, __version__)
        ver_info = (Path(__file__).resolve().parent.parent / "version_info.txt").read_text(
            encoding="utf-8"
        )
        expected_tuple_str = ".".join(str(x) for x in VERSION_TUPLE)
        self.assertIn(expected_tuple_str, ver_info)

    # --- 2. SaveVault Security & Pre-Restore Safety Snapshot ---

    def test_save_vault_blocks_path_traversal_and_absolute_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault = SaveVault(root / "vault")
            src = root / "saves"
            src.mkdir()
            (src / "slot1.sav").write_bytes(b"SAVE_V1")

            meta = vault.create_snapshot("ac4_black_flag", src, game_name="AC4")
            target = root / "restore_target"
            target.mkdir()

            for bad_rel in ("../../escaped.txt", "..\\outside.sav", "C:\\Windows\\Temp\\evil.sav", "/etc/passwd"):
                evil_meta = SnapshotMetadata(
                    snapshot_id=meta.snapshot_id,
                    game_key=meta.game_key,
                    game_name=meta.game_name,
                    timestamp=meta.timestamp,
                    source_dir=str(target),
                    snapshot_dir=meta.snapshot_dir,
                    files_count=1,
                    total_bytes=7,
                    files=[SnapshotFileEntry(rel_path=bad_rel, size=7, sha256="0" * 64)],
                )
                with self.assertRaises(ValueError):
                    vault.restore_snapshot(evil_meta, target_dir_override=target, verify_hashes=False)

            self.assertFalse((root / "escaped.txt").exists())
            self.assertFalse((root / "outside.sav").exists())

    def test_save_vault_rejects_unsafe_game_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault = SaveVault(root / "vault")
            src = root / "saves"
            src.mkdir()
            (src / "slot1.sav").write_bytes(b"DATA")

            for bad_key in ("../escape", "sub/dir", "bad\\key", "C:evil", "a*b"):
                with self.assertRaises(ValueError):
                    vault.create_snapshot(bad_key, src)

    def test_save_vault_creates_pre_restore_safety_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vault = SaveVault(root / "vault")
            saves = root / "saves"
            saves.mkdir()
            save_file = saves / "profile.sav"
            save_file.write_bytes(b"SAVE_V1_OLD")

            snap_v1 = vault.create_snapshot("far_cry_4", saves, game_name="Far Cry 4")

            # Player progresses to V2
            save_file.write_bytes(b"SAVE_V2_CURRENT")

            # Restore V1 -> must automatically take a safety snapshot of V2 first
            res = vault.restore_snapshot(snap_v1)
            self.assertEqual(save_file.read_bytes(), b"SAVE_V1_OLD")
            self.assertIsNotNone(res.safety_backup_id)

            all_snaps = vault.list_snapshots("far_cry_4")
            self.assertEqual(len(all_snaps), 2)
            safety_snap = next(s for s in all_snaps if s.snapshot_id == res.safety_backup_id)
            self.assertIn("Pre-restore safety snapshot", safety_snap.note)
            self.assertEqual((Path(safety_snap.snapshot_dir) / "data" / "profile.sav").read_bytes(), b"SAVE_V2_CURRENT")

    # --- 3. INI Encoding Preservation (cp1256 Arabic without U+FFFD) ---

    def test_ini_manager_preserves_cp1256_arabic_without_ufffd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ini_path = Path(tmp) / "game_arabic.ini"
            original_text = "; تعليق عربي\n[Player]\nName = ألعاب يوبيسوفت\nLanguage = ar\n"
            ini_path.write_bytes(original_text.encode("cp1256"))

            mgr = IniManager()
            doc = mgr.load(ini_path)
            self.assertEqual(doc.encoding, "cp1256")
            self.assertEqual(doc.get("Player", "Name"), "ألعاب يوبيسوفت")
            self.assertNotIn("\ufffd", doc.to_text())

            # Edit an unrelated key and save back -> Arabic text & cp1256 encoding remain lossless
            doc.set("Player", "Language", "en")
            mgr.save(doc, ini_path, create_backup=False)

            raw_after = ini_path.read_bytes()
            decoded_after = raw_after.decode("cp1256")
            self.assertIn("ألعاب يوبيسوفت", decoded_after)
            self.assertIn("تعليق عربي", decoded_after)
            self.assertIn("Language = en", decoded_after)
            self.assertNotIn("\ufffd", decoded_after)

    # --- 4. FileDeployer AV Classification & User-Modified Rollback Guard ---

    def test_is_av_block_does_not_misclassify_generic_file_not_found(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src.dll"
            dst = root / "dst" / "target.dll"
            src.write_bytes(b"PAYLOAD")
            deployer = FileDeployer(backup_root=root / "backups")

            # Case A: FileNotFoundError DURING copy (before wrote_ok) -> generic failure, NOT antivirus
            with mock.patch("core.file_deployer._atomic_copy_file", side_effect=FileNotFoundError("path missing")):
                res_generic = deployer.deploy_file(src, dst, mode="copy", confirmed=True)
            self.assertEqual(res_generic.status, "failed")
            self.assertNotIn("Antivirus / Windows Defender", res_generic.message)

            # Case B: Copy succeeds, then dst disappears before post-write verify -> antivirus quarantine!
            def _copy_then_quarantine(s: Path, d: Path) -> None:
                d.parent.mkdir(parents=True, exist_ok=True)
                # Simulate AV deleting destination immediately after atomic copy
                return None

            with mock.patch("core.file_deployer._atomic_copy_file", side_effect=_copy_then_quarantine):
                res_av = deployer.deploy_file(src, dst, mode="copy", confirmed=True)
            self.assertEqual(res_av.status, "failed")
            self.assertIn("Antivirus / Windows Defender", res_av.message)

    def test_restore_folder_deployment_preserves_user_modified_created_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            dst = root / "dst"
            src.mkdir()
            dst.mkdir()
            (src / "custom.ini").write_text("[Settings]\nLang = en\n", encoding="utf-8")
            (src / "helper.txt").write_text("UNTOUCHED", encoding="utf-8")

            deployer = FileDeployer(backup_root=root / "backups")
            batch = deployer.deploy_folder(src, dst, create_backup=True, confirmed=True)
            assert batch.batch_id is not None

            # User edits custom.ini after deployment
            (dst / "custom.ini").write_text("[Settings]\nLang = ar\nUserNote = keep me\n", encoding="utf-8")

            report = deployer.restore_folder_deployment(batch.batch_id, confirmed=True)
            self.assertEqual(report.status, "completed")
            # Unmodified file deleted, user-modified file preserved in place + backed up!
            self.assertFalse((dst / "helper.txt").exists())
            self.assertTrue((dst / "custom.ini").is_file())
            self.assertIn("UserNote = keep me", (dst / "custom.ini").read_text(encoding="utf-8"))
            self.assertEqual(len(report.preserved_modified_files), 1)
            self.assertTrue(any(b.operation == "pre_rollback_modified" for b in deployer.list_backups()))

    # --- 5. Arabic Path Roundtrip ("ألعاب يوبيسوفت") ---

    def test_arabic_path_roundtrip_across_core_modules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            arabic_root = Path(tmp) / "ألعاب يوبيسوفت" / "لعبة_اختبار"
            src_dir = arabic_root / "مصدر"
            game_dir = arabic_root / "اللعبة"
            gse_root = arabic_root / "حفظ_الانجازات"
            vault_root = arabic_root / "خزنة_الحفظ"
            src_dir.mkdir(parents=True)
            game_dir.mkdir(parents=True)

            # FileDeployer deploy + rollback in Arabic path
            src_file = src_dir / "config.txt"
            src_file.write_text("مرحباً بالعالم", encoding="utf-8")
            deployer = FileDeployer(backup_root=arabic_root / "نسخ_احتياطية")
            res = deployer.deploy_file(src_file, game_dir / "config.txt", confirmed=True)
            self.assertEqual(res.status, "completed")
            self.assertEqual((game_dir / "config.txt").read_text(encoding="utf-8"), "مرحباً بالعالم")

            # IniManager in Arabic path
            ini_path = game_dir / "uplay_ach_map.ini"
            ini_mgr = IniManager()
            ini_mgr.edit_entries(ini_path, "Settings", {"SteamAppId": "298110", "Note": "ألعاب يوبيسوفت"})
            self.assertEqual(ini_mgr.load(ini_path).get("Settings", "Note"), "ألعاب يوبيسوفت")

            # GSESavesWriter in Arabic path
            writer = GSESavesWriter(gse_saves_root=gse_root)
            wr = writer.record_unlock("298110", "FarCry4_Ach_1", earned_time=1700000500)
            self.assertEqual(wr.status, "written")
            self.assertTrue(writer.read_achievements("298110")["FarCry4_Ach_1"]["earned"])

            # SaveVault in Arabic path
            save_dir = game_dir / "Saves"
            save_dir.mkdir()
            (save_dir / "1.save").write_bytes(b"ARABIC_PATH_SAVE")
            vault = SaveVault(vault_root)
            snap = vault.create_snapshot("far_cry_4", save_dir, game_name="Far Cry 4")
            (save_dir / "1.save").write_bytes(b"MODIFIED")
            vault.restore_snapshot(snap)
            self.assertEqual((save_dir / "1.save").read_bytes(), b"ARABIC_PATH_SAVE")

    # --- 6. Item 6 Hardening Tests (DLLManager, PE mmap, Registry, LumaPlay Rollback) ---

    def test_dll_manager_propagates_deploy_failure_and_quarantines_corrupt_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "dll_state"
            state_dir.mkdir()
            (state_dir / "dll_history.json").write_text("{broken dll history", encoding="utf-8")

            emitted = []
            mgr = DLLManager(state_dir=state_dir, on_log=emitted.append)
            with self.assertLogs("ubisoft_ach_hub", level=logging.WARNING):
                self.assertEqual(mgr.list_history(), [])
            self.assertEqual(len(list(state_dir.glob("dll_history.json.corrupt-*"))), 1)

            src_dll = root / "custom.dll"
            src_dll.write_bytes(_build_minimal_pe_bytes(PE_MACHINE_X64, is_dll=True))
            game_dir = root / "game"
            game_dir.mkdir()

            failed_res = DeploymentResult(
                action="copy",
                status="failed",
                source_path=src_dll,
                dest_path=game_dir / "custom.dll",
                message="Simulated AV block during deploy",
            )
            with mock.patch.object(mgr.deployer, "deploy_file", return_value=failed_res):
                with self.assertRaises(OSError) as ctx:
                    mgr.install_dll(src_dll, game_dir, confirmed=True)
            self.assertIn("Simulated AV block", str(ctx.exception))
            history = mgr.list_history()
            self.assertEqual(len(history), 1)
            self.assertEqual(history[0].status, "failed")

    def test_pe_detector_mmap_handles_zero_byte_file_and_releases_windows_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            empty_exe = root / "empty.exe"
            empty_exe.write_bytes(b"")
            res_empty = parse_pe(empty_exe)
            self.assertFalse(res_empty.is_pe)
            self.assertIn("Empty file", res_empty.error or "")

            valid_dll = root / "valid64.dll"
            valid_dll.write_bytes(_build_minimal_pe_bytes(PE_MACHINE_X64, is_dll=True))
            res_valid = parse_pe(valid_dll)
            self.assertTrue(res_valid.is_pe)
            self.assertEqual(res_valid.arch, "x64")
            self.assertTrue(res_valid.is_dll)

            # Immediately unlink/rename to prove mmap and file handle were closed with zero lock on Windows
            renamed = root / "renamed64.dll"
            valid_dll.rename(renamed)
            renamed.unlink()
            self.assertFalse(renamed.exists())

    def test_registry_manager_rejects_relative_install_dir(self) -> None:
        for bad_path in (".", ".\\", "./", "..\\Ubisoft", "Ubisoft\\Launcher", "relative/path"):
            with self.assertRaises(ValueError, msg=f"Should reject relative path {bad_path!r}"):
                normalize_install_dir(bad_path)

        self.assertEqual(normalize_install_dir("c:/Program Files/Ubisoft/"), r"C:\Program Files\Ubisoft")
        self.assertEqual(normalize_install_dir(r"\\Server\Games\Ubisoft"), r"\\Server\Games\Ubisoft")

    def test_lumaplay_rollback_continues_past_single_backup_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bkp_root = root / "bkp"
            game_dir = root / "game"
            game_dir.mkdir()
            deployer = FileDeployer(backup_root=bkp_root)

            good_file = game_dir / "good.dll"
            good_file.write_bytes(b"ORIG_GOOD")
            good_entry = deployer.backup_file(good_file, operation="test")
            assert good_entry is not None
            good_file.write_bytes(b"OVERWRITTEN")

            missing_entry = BackupEntry(
                backup_id="nonexistent_backup_id",
                timestamp="2026-01-01T00:00:00Z",
                original_path=str(game_dir / "missing.dll"),
                backup_path=str(bkp_root / "missing.bak"),
                sha256="0" * 64,
                size=10,
                operation="test",
            )
            created_file = game_dir / "LumaPlay.ini"
            created_file.write_text("[LumaPlay]\n", encoding="utf-8")

            fake_insp = GameFolderInspection(
                game_dir=game_dir, main_exe=None, exe_report=None, arch="x86", profile="r1_2013", recommended_loader_asset=None
            )
            rep = LumaPlayDeploymentReport(
                ok=True,
                game_dir=game_dir,
                exe_dir=game_dir,
                inspection=fake_insp,
                backup_root=bkp_root,
                backups=[good_entry, missing_entry],
                created_files=[created_file],
            )
            errors = rollback_lumaplay_deployment(rep)
            self.assertEqual(len(errors), 1)
            self.assertIn("nonexistent_backup_id", errors[0])
            # Good backup STILL restored and created_file STILL deleted!
            self.assertEqual(good_file.read_bytes(), b"ORIG_GOOD")
            self.assertFalse(created_file.exists())

    # --- 7. Main Thread Safety, Queue Pump, Watcher Stop Event & Fatal Dialog ---

    def test_build_writer_and_adapter_do_not_access_tk_vars_on_worker_thread(self) -> None:
        class _ForbiddenTkVar:
            def get(self):
                raise AssertionError("Worker thread must NEVER call TkVar.get()!")

        gui = object.__new__(app_main.UbisoftAchHubGUI)
        gui._settings_lock = threading.Lock()
        gui._runtime_settings = {
            "gse_root": str(Path(tempfile.gettempdir()) / "gse_test"),
            "mirror_goldberg": True,
            "dry_run": True,
            "selected_adapter": "LumaPlay (R1)",
            "log_override": "",
        }
        gui.gse_root_var = _ForbiddenTkVar()
        gui.mirror_goldberg_var = _ForbiddenTkVar()
        gui.dry_run_var = _ForbiddenTkVar()
        gui.selected_adapter_var = _ForbiddenTkVar()
        gui.log_override_var = _ForbiddenTkVar()
        gui.mappings_dir = Path(tempfile.gettempdir())
        gui.data_root = Path(tempfile.gettempdir())
        gui._ui_log_queue = queue.Queue()

        result: dict = {}

        def _worker() -> None:
            result["writer"] = gui._build_writer()
            result["adapter"] = gui._build_adapter()

        t = threading.Thread(target=_worker)
        t.start()
        t.join(timeout=3.0)
        self.assertFalse(t.is_alive())
        self.assertTrue(result["writer"].dry_run)
        self.assertTrue(result["writer"].mirror_goldberg_steam)
        self.assertEqual(result["adapter"].adapter_id, "lumaplay")

    def test_ui_log_queue_and_per_thread_watcher_stop_event(self) -> None:
        gui = object.__new__(app_main.UbisoftAchHubGUI)
        gui._ui_log_queue = queue.Queue()
        gui._ui_status_queue = queue.Queue()
        gui._quitting = False
        gui.root = mock.MagicMock()

        # Worker thread logging must enqueue without calling root.after()
        gui._log_threadsafe("hello from worker")
        gui.root.after.assert_not_called()
        self.assertIn("hello from worker", gui._ui_log_queue.get_nowait())

        # Per-thread stop event isolation
        gui._watch_thread = None
        gui._watch_stop_event = None
        ev1 = threading.Event()
        gui._watch_stop_event = ev1
        gui._stop_watcher()
        self.assertTrue(ev1.is_set())
        self.assertIsNone(gui._watch_stop_event)

    def test_show_fatal_startup_dialog_uses_win32_messageboxw(self) -> None:
        if sys.platform != "win32":
            self.skipTest("Win32 MessageBoxW test only applies on Windows")
        with mock.patch("main.ctypes.windll.user32.MessageBoxW") as mock_mb:
            app_main._show_fatal_startup_dialog("Fatal", "Boot failed")
        mock_mb.assert_called_once_with(0, "Boot failed", "Fatal", 0x10)

    # --- 8. Redacted Diagnostics ZIP ---

    def test_export_diagnostics_zip_redacts_steam_api_key_and_personal_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app_dir = root / "app"
            data_dir = root / "data"
            (data_dir / "logs").mkdir(parents=True)
            (data_dir / "deploy_backups").mkdir(parents=True)
            app_dir.mkdir(parents=True)

            secret_key = "SUPER_SECRET_STEAM_KEY_987654321"
            cfg_path = data_dir / "hub_config.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "steam_api_key": secret_key,
                        "ubisoft_cache_path": r"C:\Users\SecretPlayerName\AppData\Local\Ubisoft",
                        "mirror_goldberg": True,
                        "registered_games": [
                            {
                                "game_key": "far_cry_4",
                                "exe_name": "FarCry4.exe",
                                "game_dir": r"C:\Users\SecretPlayerName\Desktop\Far Cry 4\bin",
                                "adapter_name": "LumaPlay (R1)",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            log_path = data_dir / "logs" / "ubisoft_ach_hub.log"
            log_path.write_text(
                f"2026-12-12 [INFO] Started at C:\\Users\\SecretPlayerName\\Hub\n"
                f"2026-12-12 [INFO] URL https://api.steampowered.com/?key={secret_key}&appid=298110\n",
                encoding="utf-8",
            )
            ops_path = data_dir / "deploy_backups" / "operation_log.json"
            ops_path.write_text(
                json.dumps([{"dest_path": r"C:\Users\SecretPlayerName\Games\FC4\uplay_r1_loader64.dll"}]),
                encoding="utf-8",
            )

            zip_path = export_diagnostics_zip(
                output_dir=root / "out",
                app_dir=app_dir,
                data_dir=data_dir,
                runtime_paths=RuntimePaths.from_root(app_dir),
                config_path=cfg_path,
                log_path=log_path,
                operation_log_path=ops_path,
            )
            self.assertTrue(zip_path.is_file())
            self.assertTrue(zip_path.name.startswith("diagnostics-"))

            with zipfile.ZipFile(zip_path, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("diagnostics_summary.json", names)
                self.assertIn("logs/ubisoft_ach_hub.log", names)
                self.assertIn("operation_log.json", names)
                self.assertIn("hub_config.redacted.json", names)

                # Strict check: secret API key and personal username must NOT appear anywhere in ZIP!
                for member in names:
                    text = zf.read(member).decode("utf-8")
                    self.assertNotIn(secret_key, text, f"API key leaked in {member}!")
                    self.assertNotIn("SecretPlayerName", text, f"Personal username leaked in {member}!")

                redacted_cfg = json.loads(zf.read("hub_config.redacted.json").decode("utf-8"))
                self.assertEqual(redacted_cfg["steam_api_key"], "[REDACTED]")
                self.assertIn("<REDACTED>", redacted_cfg["ubisoft_cache_path"])
                self.assertIn("<REDACTED>", redacted_cfg["registered_games"][0]["game_dir"])

                summary = json.loads(zf.read("diagnostics_summary.json").decode("utf-8"))
                self.assertEqual(summary["app_version"], __version__)
                self.assertIn("runtime_inventory", summary)


if __name__ == "__main__":
    unittest.main()
