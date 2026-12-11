"""Unit tests for PE inspection, DLLManager, FileDeployer, and IniManager using real temp directories."""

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

from core.detector import IMAGE_FILE_DLL, PE_MACHINE_X64, PE_MACHINE_X86, inspect_pe_file  # noqa: E402
from core.dll_manager import DLLManager, DLLValidationError  # noqa: E402
from core.file_deployer import (  # noqa: E402
    ConfirmationRequiredError,
    FileDeployer,
    RestrictedTargetError,
    compute_sha256,
)
from core.ini_manager import (  # noqa: E402
    AppSettingsManager,
    IniDocument,
    IniManager,
    IniValidationError,
    RestrictedIniKeyError,
    save_achievement_mapping_ini,
    validate_ini_text,
)
from core.mapper import load_ini_mapping  # noqa: E402

GAMES_DB_PATH = PROJECT_ROOT / "games_db.json"


def _write_synthetic_pe(
    path: Path,
    machine: int,
    is_dll: bool = False,
    payload: bytes = b"",
) -> Path:
    """Write a minimal valid Windows PE header (EXE or DLL) with optional distinguishing payload."""
    dos_header = bytearray(0x80)
    dos_header[0:2] = b"MZ"
    struct.pack_into("<I", dos_header, 0x3C, 0x80)

    characteristics = IMAGE_FILE_DLL if is_dll else 0x0002  # IMAGE_FILE_EXECUTABLE_IMAGE
    coff = bytearray(24)
    coff[0:4] = b"PE\x00\x00"
    struct.pack_into("<H", coff, 4, machine)
    struct.pack_into("<H", coff, 22, characteristics)

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(dos_header) + bytes(coff) + payload)
    return path


class TestPEInspection(unittest.TestCase):
    def test_inspect_exe_dll_and_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            exe86 = _write_synthetic_pe(root / "game32.exe", PE_MACHINE_X86, is_dll=False)
            exe64 = _write_synthetic_pe(root / "game64.exe", PE_MACHINE_X64, is_dll=False)
            dll86 = _write_synthetic_pe(root / "overlay32.dll", PE_MACHINE_X86, is_dll=True)
            dll64 = _write_synthetic_pe(root / "overlay64.dll", PE_MACHINE_X64, is_dll=True)
            bad = root / "plain.dll"
            bad.write_bytes(b"NOT_A_PE")

            i_exe86 = inspect_pe_file(exe86)
            self.assertTrue(i_exe86.is_pe)
            self.assertEqual(i_exe86.arch, "x86")
            self.assertFalse(i_exe86.is_dll)

            i_exe64 = inspect_pe_file(exe64)
            self.assertTrue(i_exe64.is_pe)
            self.assertEqual(i_exe64.arch, "x64")
            self.assertFalse(i_exe64.is_dll)

            i_dll86 = inspect_pe_file(dll86)
            self.assertTrue(i_dll86.is_pe)
            self.assertEqual(i_dll86.arch, "x86")
            self.assertTrue(i_dll86.is_dll)

            i_dll64 = inspect_pe_file(dll64)
            self.assertTrue(i_dll64.is_pe)
            self.assertEqual(i_dll64.arch, "x64")
            self.assertTrue(i_dll64.is_dll)

            i_bad = inspect_pe_file(bad)
            self.assertFalse(i_bad.is_pe)
            self.assertIsNone(i_bad.arch)
            self.assertFalse(i_bad.is_dll)


class TestDLLManager(unittest.TestCase):
    def setUp(self) -> None:
        self.db = json.loads(GAMES_DB_PATH.read_text(encoding="utf-8"))

    def test_validation_arch_mismatch_non_dll_and_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            game_dir = root / "AC4"
            _write_synthetic_pe(game_dir / "AC4BFSP.exe", PE_MACHINE_X86, is_dll=False)

            dll_x86 = _write_synthetic_pe(root / "staging" / "overlay.dll", PE_MACHINE_X86, is_dll=True, payload=b"v1")
            dll_x64 = _write_synthetic_pe(root / "staging" / "overlay64.dll", PE_MACHINE_X64, is_dll=True, payload=b"v1")
            not_dll = _write_synthetic_pe(root / "staging" / "fake.dll", PE_MACHINE_X86, is_dll=False)

            mgr = DLLManager(state_dir=root / "state", games_db=self.db)

            ok = mgr.validate_dll(dll_x86, game_dir, expected_sha256=compute_sha256(dll_x86))
            self.assertTrue(ok.compatible)
            self.assertEqual(ok.dll_arch, "x86")
            self.assertEqual(ok.target_arch, "x86")
            self.assertFalse(ok.will_overwrite)

            bad_arch = mgr.validate_dll(dll_x64, game_dir)
            self.assertFalse(bad_arch.compatible)
            self.assertTrue(any("mismatch" in i.lower() for i in bad_arch.issues))

            bad_flag = mgr.validate_dll(not_dll, game_dir)
            self.assertFalse(bad_flag.compatible)
            self.assertTrue(any("IMAGE_FILE_DLL" in i for i in bad_flag.issues))

            bad_sha = mgr.validate_dll(dll_x86, game_dir, expected_sha256="0" * 64)
            self.assertFalse(bad_sha.compatible)
            self.assertTrue(any("SHA-256 mismatch" in i for i in bad_sha.issues))

    def test_install_replace_confirmation_backup_verify_rollback_and_remove(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            game_dir = root / "PoP"
            _write_synthetic_pe(game_dir / "TheLostCrown.exe", PE_MACHINE_X64, is_dll=False)

            v1_src = _write_synthetic_pe(root / "src" / "custom_overlay.dll", PE_MACHINE_X64, is_dll=True, payload=b"V1_DATA")
            v2_src = _write_synthetic_pe(root / "src_v2" / "custom_overlay.dll", PE_MACHINE_X64, is_dll=True, payload=b"V2_DATA")
            v1_hash = compute_sha256(v1_src)
            v2_hash = compute_sha256(v2_src)

            mgr = DLLManager(state_dir=root / "state", games_db=self.db)
            installed_target = game_dir / "custom_overlay.dll"

            # Dry-run fresh install touches nothing
            dry_rec = mgr.install_dll(v1_src, game_dir, dry_run=True)
            self.assertEqual(dry_rec.status, "dry_run")
            self.assertFalse(installed_target.exists())
            self.assertEqual(len(mgr.list_history()), 0)

            # Real fresh install
            rec1 = mgr.install_dll(v1_src, game_dir)
            self.assertEqual(rec1.action, "install")
            self.assertEqual(rec1.status, "completed")
            self.assertEqual(rec1.deployed_sha256, v1_hash)
            self.assertTrue(installed_target.is_file())
            self.assertEqual(compute_sha256(installed_target), v1_hash)

            # Hash verification passes
            ver1 = mgr.verify_deployment(rec1.deployment_id)
            self.assertTrue(ver1.matches)

            # Replacing existing DLL requires confirmation
            with self.assertRaises(ConfirmationRequiredError):
                mgr.install_dll(v2_src, game_dir, confirmed=False)
            # File unchanged after unconfirmed attempt
            self.assertEqual(compute_sha256(installed_target), v1_hash)

            # Confirmed replacement creates automatic backup and writes v2
            rec2 = mgr.install_dll(v2_src, game_dir, confirm_callback=lambda _p: True)
            self.assertEqual(rec2.action, "replace")
            self.assertIsNotNone(rec2.backup_id)
            self.assertEqual(rec2.previous_sha256, v1_hash)
            self.assertEqual(rec2.deployed_sha256, v2_hash)
            self.assertEqual(compute_sha256(installed_target), v2_hash)

            # Tamper detection via verify_deployment
            installed_target.write_bytes(b"TAMPERED")
            ver_bad = mgr.verify_deployment(rec2.deployment_id)
            self.assertFalse(ver_bad.matches)

            # Rollback rec2 restores original v1 bytes from verified backup
            with self.assertRaises(ConfirmationRequiredError):
                mgr.rollback_deployment(rec2.deployment_id, confirmed=False)
            rb2 = mgr.rollback_deployment(rec2.deployment_id, confirmed=True)
            self.assertEqual(rb2.action, "rollback")
            self.assertEqual(compute_sha256(installed_target), v1_hash)

            # Rollback fresh install rec1 removes DLL cleanly
            rb1 = mgr.rollback_deployment(rec1.deployment_id, confirmed=True)
            self.assertEqual(rb1.action, "rollback")
            self.assertFalse(installed_target.exists())

            # Re-install, remove with backup, then restore directly by backup_id
            mgr.install_dll(v1_src, game_dir)
            rem = mgr.remove_dll(installed_target, confirmed=True)
            self.assertFalse(installed_target.exists())
            self.assertIsNotNone(rem.backup_id)
            assert rem.backup_id is not None

            mgr.restore_backup(rem.backup_id, confirmed=True)
            self.assertTrue(installed_target.is_file())
            self.assertEqual(compute_sha256(installed_target), v1_hash)

            # Deployment history is persisted to disk
            self.assertGreaterEqual(len(mgr.list_history()), 6)

    def test_isolated_drm_loader_restriction_does_not_block_other_dlls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            game_dir = root / "AC4"
            _write_synthetic_pe(game_dir / "AC4BFSP.exe", PE_MACHINE_X86, is_dll=False)

            restricted_dll = _write_synthetic_pe(root / "src" / "uplay_r1_loader.dll", PE_MACHINE_X86, is_dll=True)
            legit_dll = _write_synthetic_pe(root / "src" / "dxgi.dll", PE_MACHINE_X86, is_dll=True, payload=b"OVERLAY")

            mgr = DLLManager(state_dir=root / "state", games_db=self.db, enforce_restrictions=True)

            # Opt-in restriction blocks protected filename only when enforce_restrictions=True
            val = mgr.validate_dll(restricted_dll, game_dir)
            self.assertTrue(val.restricted)
            self.assertFalse(val.compatible)
            with self.assertRaises(RestrictedTargetError):
                mgr.install_dll(restricted_dll, game_dir, confirmed=True)

            # Non-DRM user-provided DLL works cleanly in the exact same directory
            rec = mgr.install_dll(legit_dll, game_dir, confirmed=True)
            self.assertEqual(rec.status, "completed")
            self.assertTrue((game_dir / "dxgi.dll").is_file())

            # Default mode (enforce_restrictions=False) allows deploying any user-selected DLL freely
            open_mgr = DLLManager(state_dir=root / "state_open", games_db=self.db)
            open_rec = open_mgr.install_dll(restricted_dll, game_dir, confirmed=True)
            self.assertEqual(open_rec.status, "completed")
            self.assertTrue((game_dir / "uplay_r1_loader.dll").is_file())


class TestFileDeployer(unittest.TestCase):
    def test_copy_update_replace_remove_backup_restore_and_logging(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_dir = root / "src"
            dst_dir = root / "dst"
            src_dir.mkdir()
            dst_dir.mkdir()

            f1 = src_dir / "plugin.cfg"
            f1.write_text("version=1\n", encoding="utf-8")
            dst_f1 = dst_dir / "plugin.cfg"

            deployer = FileDeployer(backup_root=root / "backups")

            # Replace fails when destination does not exist yet
            fail_rep = deployer.deploy_file(f1, dst_f1, mode="replace")
            self.assertEqual(fail_rep.status, "failed")

            # Copy succeeds
            c1 = deployer.deploy_file(f1, dst_f1, mode="copy")
            self.assertEqual(c1.status, "completed")
            self.assertEqual(dst_f1.read_text(encoding="utf-8"), "version=1\n")

            # Update with identical content skips
            u_skip = deployer.deploy_file(f1, dst_f1, mode="update")
            self.assertEqual(u_skip.status, "skipped")

            # Update with modified content backs up v1 and writes v2
            f1.write_text("version=2\n", encoding="utf-8")
            u_write = deployer.deploy_file(f1, dst_f1, mode="update", confirmed=True)
            self.assertEqual(u_write.status, "completed")
            self.assertIsNotNone(u_write.backup_entry)
            self.assertEqual(dst_f1.read_text(encoding="utf-8"), "version=2\n")

            # Restore backup recovers v1
            assert u_write.backup_entry is not None
            rest = deployer.restore_backup(u_write.backup_entry.backup_id, confirmed=True)
            self.assertEqual(rest.status, "completed")
            self.assertEqual(dst_f1.read_text(encoding="utf-8"), "version=1\n")

            # Remove with backup & re-restore
            rem = deployer.remove_file(dst_f1, create_backup=True, confirmed=True)
            self.assertEqual(rem.status, "completed")
            self.assertFalse(dst_f1.exists())
            assert rem.backup_entry is not None
            deployer.restore_backup(rem.backup_entry.backup_id, confirmed=True)
            self.assertTrue(dst_f1.is_file())

            # Persistent operation log captured all operations
            ops = deployer.list_operations()
            self.assertGreaterEqual(len(ops), 6)
            self.assertTrue((root / "backups" / "operation_log.json").is_file())

    def test_architecture_aware_directory_deploy_and_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Layout 1: x86/ and x64/ subdirectories
            pkg = root / "pkg"
            _write_synthetic_pe(pkg / "x86" / "mod.dll", PE_MACHINE_X86, is_dll=True, payload=b"32")
            (pkg / "x86" / "mod.ini").write_text("[General]\narch = x86\n", encoding="utf-8")
            _write_synthetic_pe(pkg / "x64" / "mod.dll", PE_MACHINE_X64, is_dll=True, payload=b"64")
            (pkg / "x64" / "mod.ini").write_text("[General]\narch = x64\n", encoding="utf-8")

            dst64 = root / "game64"
            deployer = FileDeployer(backup_root=root / "backups")

            # Dry-run deploys nothing
            dry_batch = deployer.deploy_directory(pkg, dst64, target_arch="x64", dry_run=True)
            self.assertEqual(dry_batch.selected_source_dir, pkg / "x64")
            self.assertEqual(dry_batch.dry_run_count, 2)
            self.assertFalse(dst64.exists())

            # Real deploy selects x64 subfolder only
            real_batch = deployer.deploy_directory(pkg, dst64, target_arch="x64", dry_run=False)
            self.assertEqual(real_batch.completed_count, 2)
            self.assertEqual(inspect_pe_file(dst64 / "mod.dll").arch, "x64")
            self.assertIn("arch = x64", (dst64 / "mod.ini").read_text(encoding="utf-8"))

            # Layout 2: Mixed directory with both x86 and x64 DLLs + shared asset
            mixed = root / "mixed"
            _write_synthetic_pe(mixed / "hook32.dll", PE_MACHINE_X86, is_dll=True, payload=b"M32")
            _write_synthetic_pe(mixed / "hook64.dll", PE_MACHINE_X64, is_dll=True, payload=b"M64")
            (mixed / "shared.txt").write_text("ok", encoding="utf-8")

            dst86 = root / "game86"
            mixed_batch = deployer.deploy_directory(mixed, dst86, target_arch="x86")
            self.assertEqual(mixed_batch.completed_count, 2)
            self.assertTrue((dst86 / "hook32.dll").is_file())
            self.assertTrue((dst86 / "shared.txt").is_file())
            self.assertFalse((dst86 / "hook64.dll").exists())


class TestIniManager(unittest.TestCase):
    def test_create_edit_preserves_comments_and_untouched_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ini_path = Path(tmp) / "custom.ini"
            ini_path.write_text(
                "; Top header comment\n"
                "[Paths]\n"
                "# Preserve this comment\n"
                "AchSavePath = C:\\OldPath\n"
                "KeepMe = untouched_value\n"
                "\n"
                "[Formatting]\n"
                "AchSaveType = 1\n"
                "AchKeyPrefix = ACBF_Ach_\n",
                encoding="utf-8",
            )

            mgr = IniManager()
            mgr.edit_entries(ini_path, "Paths", {"AchSavePath": r"D:\GSE Saves"})

            updated_text = ini_path.read_text(encoding="utf-8")
            self.assertIn("; Top header comment", updated_text)
            self.assertIn("# Preserve this comment", updated_text)
            self.assertIn("AchSavePath = D:\\GSE Saves", updated_text)
            self.assertIn("KeepMe = untouched_value", updated_text)
            self.assertIn("AchSaveType = 1", updated_text)
            self.assertIn("AchKeyPrefix = ACBF_Ach_", updated_text)
            # Backup created before overwriting
            self.assertTrue(ini_path.with_suffix(".ini.bak").is_file())

            # Delete single entry preserves the rest
            self.assertTrue(mgr.delete_entry(ini_path, "Paths", "KeepMe"))
            after_del = ini_path.read_text(encoding="utf-8")
            self.assertNotIn("KeepMe", after_del)
            self.assertIn("AchSavePath = D:\\GSE Saves", after_del)

    def test_validate_import_merge_replace_export_and_restricted_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mgr = IniManager()

            # Create base INI
            base_ini = root / "base.ini"
            mgr.create(
                base_ini,
                sections={
                    "Paths": {"AchSavePath": "C:\\Saves", "LogPath": "C:\\Logs"},
                    "Formatting": {"AchKeyPrefix": "PRE_"},
                },
                header_comment="Base configuration",
            )

            # Import (merge) preserves LogPath while updating AchSavePath & adding [Logging]
            patch_ini = root / "patch.ini"
            mgr.create(
                patch_ini,
                sections={
                    "Paths": {"AchSavePath": "D:\\NewSaves"},
                    "Logging": {"LogLevel": "DEBUG"},
                },
            )
            merged_doc = mgr.import_ini(patch_ini, base_ini, merge=True)
            self.assertEqual(merged_doc.get("Paths", "AchSavePath"), "D:\\NewSaves")
            self.assertEqual(merged_doc.get("Paths", "LogPath"), "C:\\Logs")
            self.assertEqual(merged_doc.get("Logging", "LogLevel"), "DEBUG")

            # Export validates and writes cleanly
            exported = root / "exported.ini"
            mgr.export_ini(base_ini, exported)
            self.assertEqual(exported.read_text(encoding="utf-8"), base_ini.read_text(encoding="utf-8"))

            # Malformed INI fails validation
            bad_res = validate_ini_text("[Broken\nkey_without_equals\n")
            self.assertFalse(bad_res.valid)
            self.assertGreaterEqual(len(bad_res.errors), 2)

            # Opt-in restriction blocks keys/sections only when enforce_restrictions=True
            strict_mgr = IniManager(enforce_restrictions=True)
            with self.assertRaises(RestrictedIniKeyError):
                strict_mgr.edit_entries(base_ini, "Settings", {"UnlockAllDLC": "true"})
            with self.assertRaises(RestrictedIniKeyError):
                IniDocument().set("DRMBypass", "enabled", "1", enforce_restrictions=True)

            # Default mode (enforce_restrictions=False) allows any syntactically valid INI key/section
            mgr.edit_entries(base_ini, "Settings", {"AchSaveType": "1", "LogLevel": "INFO", "UnlockAllDLC": "true"})
            self.assertEqual(mgr.load(base_ini).get("Settings", "AchSaveType"), "1")
            self.assertEqual(mgr.load(base_ini).get("Settings", "UnlockAllDLC"), "true")

    def test_achievement_mapping_ini_and_app_settings_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            map_ini = root / "ac4_black_flag.ini"
            save_achievement_mapping_ini(map_ini, {1: "ACBF_Ach_1", 45: "ACBF_Ach_45"}, section="Achievements")
            parsed = load_ini_mapping(map_ini)
            self.assertEqual(parsed, {1: "ACBF_Ach_1", 45: "ACBF_Ach_45"})

            # Updating one entry preserves previous mapping entries
            save_achievement_mapping_ini(map_ini, {60: "ACBF_Ach_60"}, section="Achievements", preserve_existing=True)
            self.assertEqual(
                load_ini_mapping(map_ini),
                {1: "ACBF_Ach_1", 45: "ACBF_Ach_45", 60: "ACBF_Ach_60"},
            )

            # AppSettingsManager persistence
            settings_path = root / "app_settings.ini"
            app_cfg = AppSettingsManager(settings_path)
            app_cfg.save(
                {
                    "Paths": {"game_dir": r"D:\Games\AC4"},
                    "Watcher": {"mirror_goldberg": "true", "dry_run": "false"},
                    "Formatting": {"save_format": "gse_json"},
                }
            )
            loaded = app_cfg.load()
            self.assertEqual(loaded["Paths"]["game_dir"], r"D:\Games\AC4")
            self.assertEqual(loaded["Watcher"]["mirror_goldberg"], "true")
            self.assertEqual(loaded["Formatting"]["save_format"], "gse_json")

            # Invalid allowed value rejected cleanly
            with self.assertRaises(IniValidationError):
                app_cfg.save({"Logging": {"log_level": "NOT_A_LEVEL"}})


if __name__ == "__main__":
    unittest.main()
